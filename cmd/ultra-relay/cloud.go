package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/adminapi"
	"github.com/NikitaDmitryuk/ultra/internal/cloud"
	"github.com/NikitaDmitryuk/ultra/internal/cloudinstall"
	"github.com/NikitaDmitryuk/ultra/internal/config"
	"github.com/NikitaDmitryuk/ultra/internal/db"
	"github.com/NikitaDmitryuk/ultra/internal/deployansible"
	"github.com/NikitaDmitryuk/ultra/internal/exits"
)

func readCloudKey(path string) (string, error) {
	info, e := os.Stat(path)
	if e != nil || info.Mode().Perm()&0007 != 0 {
		return "", errors.New("cloud key unavailable")
	}
	value, e := os.ReadFile(path)
	if e != nil {
		return "", errors.New("cloud key unavailable")
	}
	key := strings.TrimSpace(string(value))
	if key == "" || strings.ContainsAny(key, "\r\n\t ") {
		return "", errors.New("cloud key invalid")
	}
	return key, nil
}

func configureCloud(
	ctx context.Context,
	wg *sync.WaitGroup,
	srv *adminapi.Server,
	database *db.DB,
	spec *config.Spec,
	exitMgr *exits.Manager,
	apply, refresh func(context.Context) error,
	log *slog.Logger,
) {
	socket := os.Getenv("ULTRA_ANSIBLE_SOCKET")
	if socket == "" {
		socket = "/run/ultra-ansible/controller.sock"
	}
	controller := deployansible.Client{Socket: socket}
	identity := os.Getenv("ULTRA_VULTR_SSH_KEY_FILE")
	bridgeIP := os.Getenv("ULTRA_VULTR_BRIDGE_IP")
	stateDir := os.Getenv("ULTRA_VULTR_STATE_DIR")
	if stateDir == "" {
		stateDir = "/var/lib/ultra-relay/vultr"
	}
	routes := db.NewRouteRepo(database)
	srv.GamingRoutes = routes
	srv.ReplicationStatus = database.BridgeReplicationStatus
	srv.DatabaseStatus = func(ctx context.Context) db.DatabaseStatus {
		return deploymentDatabaseStatus(ctx, database, spec)
	}
	store := db.NewCloudRepo(database)
	srv.CloudOperationHistory = store
	p := &cloudinstall.Provisioner{
		DB:       database,
		Bridge:   spec,
		Exits:    exitMgr,
		Routes:   routes,
		Identity: identity,
		BridgeIP: bridgeIP,
		StateDir: stateDir,
		Apply:    apply,
		Refresh:  refresh,
	}
	p.Configurer = controller
	srv.TopologyReady = func(ctx context.Context) error {
		if err := controller.Ready(ctx); err != nil {
			return err
		}
		return p.GamingJobsSettled(ctx)
	}
	srv.TopologyFrozen = func(ctx context.Context) (bool, error) {
		frozen, err := controller.TopologyFrozen(ctx)
		if err != nil || !frozen {
			return frozen, err
		}
		if err := p.GamingJobsSettled(ctx); err != nil {
			return false, err
		}
		return true, nil
	}
	binary, e := os.Executable()
	if e != nil {
		return
	}
	p.Binary = binary
	var quotaAPI *cloud.Vultr
	defer func() { wg.Add(1); go func() { defer wg.Done(); runQuotas(ctx, database, quotaAPI, apply, log) }() }()
	path := os.Getenv("ULTRA_VULTR_KEY_FILE")
	if path == "" {
		return
	}
	key, e := readCloudKey(path)
	if e != nil {
		log.Warn("Vultr automation unavailable: API key not configured")
		return
	}
	api := cloud.NewVultr(key)
	quotaAPI = api
	p.API = api
	p.RefreshQuota = func(ctx context.Context) error {
		return refreshBandwidth(ctx, db.NewQuotaRepo(database), api, time.Now())
	}
	srv.Cloud = &cloud.Service{
		LockTopology:      srv.LockTopologyMutation,
		TopologyReady:     srv.TopologyReady,
		IngressInstanceID: os.Getenv("ULTRA_SUBSCRIPTION_INGRESS_INSTANCE_ID"),
		API:               api,
		Store:             store,
		Provisioner:       p,
		Log:               log,
	}
	srv.GamingToggleSupported = p.GamingToggleSupported
	wg.Add(2)
	go func() { defer wg.Done(); srv.Cloud.Run(ctx) }()
	go func() { defer wg.Done(); p.RunGaming(ctx, srv.LockTopologyMutation, log) }()
}

func deploymentDatabaseStatus(ctx context.Context, database *db.DB, spec *config.Spec) db.DatabaseStatus {
	status := database.DatabaseStatus(ctx)
	if spec != nil && spec.Database != nil && spec.Database.PrimaryHost != "" {
		host := spec.Database.PrimaryHost
		status.PrimaryHost = &host
	}
	return status
}
