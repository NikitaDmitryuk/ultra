package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/db"
	"github.com/NikitaDmitryuk/ultra/internal/installplan"
)

// This command intentionally remains separate from prepare/apply/replacement.
func runManualUpdateMigrate(args []string, out io.Writer) error {
	return runManualUpdateSchemaOperation(args, out, false)
}

func runManualUpdateCloseRollback(args []string, out io.Writer) error {
	return runManualUpdateSchemaOperation(args, out, true)
}

func runManualUpdateSchemaOperation(args []string, out io.Writer, closeRollback bool) error {
	name := "manual-update-migrate"
	if closeRollback {
		name = "manual-update-close-rollback"
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(out)
	config := flags.String("config", "install.config", "canonical operator configuration")
	bundle := flags.String("bundle", "", "committed manual-update bundle")
	confirmation := flags.String("confirm-revision", "", "exact release commit authorized for schema migration")
	from := flags.Int("from-schema", 0, "exact reviewed starting schema version")
	irreversible := flags.Bool(
		"confirm-irreversible-traffic-compaction",
		false,
		"close legacy traffic rollback window after runtime acceptance",
	)
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *bundle == "" || flags.NArg() != 0 {
		return errors.New("--bundle is required; unexpected positional arguments are rejected")
	}
	release, err := readManualUpdateRelease(*bundle)
	if err != nil {
		return err
	}
	if release.SourceKind == "worktree" || *confirmation != release.Commit {
		return errors.New("schema migration requires a committed bundle and matching --confirm-revision")
	}
	if closeRollback && !*irreversible {
		return errors.New("closing rollback requires --confirm-irreversible-traffic-compaction after runtime acceptance")
	}
	if !closeRollback && *irreversible {
		return errors.New("irreversible acknowledgement belongs to manual-update-close-rollback")
	}
	var migrations []string
	if closeRollback {
		*from = release.SchemaMax
	} else {
		migrations, err = db.ManualUpdateMigrationSQL(*from, release.SchemaMax)
		if err != nil {
			return err
		}
	}
	// SQL comes from this executable's embedded sources. Bind those sources to
	// the explicitly authorized release instead of trusting arbitrary local SQL.
	manifest, _, err := readManualUpdateStage(*bundle, runtime.GOARCH, "bridge", release)
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	self, err := os.ReadFile(executable)
	if err != nil {
		return err
	}
	if digestManualUpdate(self) != manifest.SHA256["ultra-install"] {
		return errors.New("run the installer from the authorized bundle for schema migration")
	}
	plan, err := installplan.LoadLifecycleConfig(*config)
	if err != nil {
		return err
	}
	if err = installplan.ValidatePlan(plan); err != nil {
		return err
	}
	if !plan.Database.Enabled || plan.Database.PrimaryHost == "" || plan.Automation == nil || plan.Automation.KnownHostsFile == "" {
		return errors.New("schema migration requires a dedicated primary and pinned SSH hosts")
	}
	lock, err := openOperatorLock(
		filepath.Join(filepath.Dir(*config), "."+filepath.Base(*config)+".manual-deploy.lock"),
		uint32(os.Geteuid()),
	)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	before, err := observeReplacementPrimary(ctx, plan)
	if err != nil {
		return err
	}
	if !closeRollback && validateUnchangedDatabaseSchema(before, release.SchemaMax) == nil {
		_, err = fmt.Fprintln(out, "schema migration already applied; runtime activation remains separate")
		return err
	}
	wantBefore := *from
	if closeRollback {
		wantBefore = release.SchemaMax
	}
	if err = validateUnchangedDatabaseSchema(before, wantBefore); err != nil {
		return err
	}
	payload, err := json.Marshal(
		manualMigrationRequest{
			Primary:       before,
			From:          *from,
			To:            release.SchemaMax,
			SQL:           migrations,
			CloseRollback: closeRollback,
			User:          plan.Database.User,
		},
	)
	if err != nil {
		return err
	}
	key := plan.Database.SSHIdentity
	if key == "" {
		key = plan.SSH.Identity
	}
	_, submitErr := retainedMutation(ctx, plan, plan.Database.PrimaryHost, key, true, manualMigrationProgram, []string{string(payload)})
	// Never replay a mutation on a lost response. Reconcile against primary.
	after, observeErr := observeReplacementPrimary(ctx, plan)
	if observeErr != nil {
		return errors.Join(submitErr, observeErr)
	}
	if !sameManualMigrationPrimary(before, after) || validateUnchangedDatabaseSchema(after, release.SchemaMax) != nil {
		return errors.Join(submitErr, errors.New("schema migration outcome is not confirmed; inspect primary before retrying"))
	}
	if closeRollback {
		raw, readErr := retainedRemote(
			ctx,
			plan,
			plan.Database.PrimaryHost,
			key,
			true,
			manualMigrationRollbackStatusProgram,
			[]string{plan.Database.Name},
		)
		var status struct {
			AllowDelete bool `json:"allow_delete"`
		}
		if readErr != nil || json.Unmarshal(raw, &status) != nil || !status.AllowDelete {
			return errors.Join(submitErr, readErr, errors.New("rollback closure is not confirmed; inspect primary before retrying"))
		}
		_, err = fmt.Fprintln(out, "legacy traffic rollback window closed; raw traffic deletion is now permitted")
		return err
	}
	_, err = fmt.Fprintf(out, "schema migration %d -> %d confirmed; runtime activation remains separate\n", *from, release.SchemaMax)
	return err
}

type manualMigrationRequest struct {
	Primary       replacementPrimary `json:"primary"`
	From          int                `json:"from"`
	To            int                `json:"to"`
	SQL           []string           `json:"sql"`
	CloseRollback bool               `json:"close_rollback"`
	User          string             `json:"user"`
}

func sameManualMigrationPrimary(before, after replacementPrimary) bool {
	before.Migrations, after.Migrations = "", ""
	return reflect.DeepEqual(before, after)
}

const manualMigrationProgram = `import json,sys,subprocess,os
r=json.loads(sys.argv[1]);p=r['primary']
transitions={(26,28):(27,28),(26,29):(27,28,29),(28,29):(29,),(26,30):(27,28,29,30),(28,30):(29,30),(29,30):(30,)}
close=bool(r.get('close_rollback'))
if close:
 if r['from']!=r['to'] or r['sql']:raise ValueError('migration_request_invalid')
else:
 versions=transitions.get((r['from'],r['to']))
 if not versions or len(r['sql'])!=len(versions):raise ValueError('migration_request_invalid')
if os.geteuid()!=0 or not r.get('user'):raise ValueError('migration_request_invalid')
def literal(value):return "'"+str(value).replace("'","''")+"'"
q="BEGIN; SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='40s'; SET LOCAL search_path=public; SELECT pg_advisory_xact_lock(817365004); LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;\n"
q+="DO $guard$ BEGIN IF pg_is_in_recovery() OR (SELECT system_identifier::text FROM pg_control_system())<>"+literal(p['system_identifier'])+" OR current_database()<>"+literal(p['database'])+" OR (SELECT oid::bigint FROM pg_database WHERE datname=current_database())<>"+str(int(p['database_oid']))+" OR (SELECT COALESCE(string_agg(version::text,',' ORDER BY version),'') FROM public.schema_migrations)<>"+literal(p['migrations'])+" THEN RAISE EXCEPTION 'migration_primary_or_schema_changed'; END IF; END $guard$;\n"
q+='SET LOCAL ROLE "'+r['user'].replace('"','""')+'";\n'
if r.get('close_rollback'):
 q+="DO $close$ BEGIN UPDATE public.traffic_compaction_state SET allow_delete=true WHERE singleton; IF NOT FOUND THEN RAISE EXCEPTION 'migration_compaction_state_missing'; END IF; END $close$;\n"
else:
 for version,sql in zip(transitions[(r['from'],r['to'])],r['sql']):q+=sql+"\nINSERT INTO public.schema_migrations(version) VALUES("+str(version)+");\n"
q+="COMMIT;"
result=subprocess.run(['runuser','-u','postgres','--','psql','--no-psqlrc','-qAt','-v','ON_ERROR_STOP=1','-d',p['database']],input=q,capture_output=True,text=True,timeout=50,env=dict(os.environ,PGOPTIONS='-c default_transaction_read_only=off'))
if result.returncode:raise ValueError('migration_transaction_failed')
print(json.dumps({'migrated':True}))
`

const manualMigrationRollbackStatusProgram = `import subprocess,json,sys,os
q="BEGIN READ ONLY; SELECT json_build_object('allow_delete',allow_delete) FROM public.traffic_compaction_state WHERE singleton; ROLLBACK;"
r=subprocess.run(['runuser','-u','postgres','--','psql','--no-psqlrc','-qAt','-v','ON_ERROR_STOP=1','-d',sys.argv[1]],input=q,capture_output=True,text=True,timeout=20,env=dict(os.environ,PGOPTIONS='-c default_transaction_read_only=on'))
if r.returncode:raise ValueError('migration_status_read_failed')
print(json.dumps(json.loads(r.stdout)))
`
