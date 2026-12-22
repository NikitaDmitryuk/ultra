package bot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/config"
	"github.com/NikitaDmitryuk/ultra/internal/db"
	"github.com/NikitaDmitryuk/ultra/internal/subscriptionmeta"
)

const subscriptionCacheLifetime = 24 * time.Hour
const maxSubscriptionCacheSize = 32 << 20

type cachedSubscription struct {
	Body        []byte            `json:"body"`
	Headers     map[string]string `json:"headers"`
	ConfirmedAt time.Time         `json:"confirmed_at"`
}
type subscriptionCacheSnapshot struct {
	Version         int                           `json:"version"`
	Revision        int64                         `json:"revision,omitempty"`
	HappDefaultJSON bool                          `json:"happ_default_json,omitempty"`
	HappExitPing    bool                          `json:"happ_exit_ping,omitempty"`
	BotUsername     string                        `json:"bot_username,omitempty"`
	Entries         map[string]cachedSubscription `json:"entries"`
}
type subscriptionCache struct {
	mu                   sync.RWMutex
	refreshMu            sync.Mutex
	revokedDuringRefresh map[string]struct{}
	revocationOverflow   bool
	path                 string
	entries              map[string]cachedSubscription
	generation           uint64
	revision             int64
	revisionPending      bool
	happDefaultJSON      bool
	happExitPing         bool
	botUsername          string
}

func subscriptionDigest(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}
func subscriptionCacheKey(token, query string) string { return subscriptionDigest(token) + "?" + query }

// ConfigureSubscriptionCache must be called before HTTP or workers start.
func (b *Bot) ConfigureSubscriptionCache(path string) error {
	c := &subscriptionCache{path: path, entries: map[string]cachedSubscription{}}
	b.subscriptionCache = c
	file, err := os.Open(path)
	var data []byte
	if err == nil {
		defer func() { _ = file.Close() }()
		info, statErr := file.Stat()
		if statErr != nil || !info.Mode().IsRegular() || info.Size() > maxSubscriptionCacheSize {
			return errors.New("invalid subscription cache file")
		}
		data, err = io.ReadAll(io.LimitReader(file, maxSubscriptionCacheSize+1))
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("subscription cache cannot be read")
	}
	if err == nil {
		var snapshot subscriptionCacheSnapshot
		if len(data) > maxSubscriptionCacheSize || json.Unmarshal(data, &snapshot) != nil || snapshot.Version != 1 ||
			snapshot.Revision < 0 {
			return errors.New("invalid subscription cache")
		}
		if !validSubscriptionMetadataGeneration(snapshot) {
			return errors.New("invalid subscription cache metadata generation")
		}
		c.revision = snapshot.Revision
		c.happDefaultJSON = snapshot.HappDefaultJSON
		c.happExitPing = snapshot.HappExitPing
		if validBotUsername(snapshot.BotUsername) {
			c.botUsername = snapshot.BotUsername
		}
		for k, v := range snapshot.Entries {
			if validSubscriptionTime(v.ConfirmedAt, time.Now()) {
				c.entries[k] = v
			}
		}
	}
	b.subscriptionCache = c
	return nil
}
func validSubscriptionTime(at, now time.Time) bool {
	return !at.IsZero() && !now.Before(at) && now.Sub(at) < subscriptionCacheLifetime
}
func (c *subscriptionCache) get(key string) (cachedSubscription, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	v, ok := c.entries[key]
	return v, ok && validSubscriptionTime(v.ConfirmedAt, time.Now())
}
func (c *subscriptionCache) fresh() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, v := range c.entries {
		if validSubscriptionTime(v.ConfirmedAt, time.Now()) {
			return true
		}
	}
	return false
}
func (c *subscriptionCache) replace(entries map[string]cachedSubscription) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.replaceLocked(entries)
}
func (c *subscriptionCache) replaceLocked(entries map[string]cachedSubscription) error {
	if !validSubscriptionMetadataGeneration(subscriptionCacheSnapshot{HappExitPing: c.happExitPing, Entries: entries}) {
		return errors.New("subscription cache metadata generation mismatch")
	}
	// Publish memory only after the durable file has been committed.
	data, err := json.Marshal(
		subscriptionCacheSnapshot{
			Version:         1,
			Revision:        c.revision,
			HappDefaultJSON: c.happDefaultJSON,
			HappExitPing:    c.happExitPing,
			BotUsername:     c.botUsername,
			Entries:         entries,
		},
	)
	if err != nil || len(data) > maxSubscriptionCacheSize {
		return errors.New("subscription cache too large")
	}
	if c.path != "" {
		dir := filepath.Dir(c.path)
		if err = os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		f, err := os.CreateTemp(dir, ".subscription-cache-*")
		if err != nil {
			return err
		}
		name := f.Name()
		defer func() { _ = os.Remove(name) }()
		if err = f.Chmod(0600); err == nil {
			_, err = f.Write(data)
		}
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
		if err = os.Rename(name, c.path); err != nil {
			return err
		}
		d, err := os.Open(dir)
		if err != nil {
			return err
		}
		err = d.Sync()
		_ = d.Close()
		if err != nil {
			return err
		}
	}
	c.entries = entries
	c.revisionPending = false
	return nil
}

func (c *subscriptionCache) setBotUsername(username string) error {
	if !validBotUsername(username) {
		return errors.New("invalid bot username")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.botUsername == username {
		return nil
	}
	previous := c.botUsername
	c.botUsername = username
	if err := c.replaceLocked(c.entries); err != nil {
		c.botUsername = previous
		return err
	}
	return nil
}
func (b *Bot) invalidateRevokedSubscription(digest string) {
	if b.subscriptionCache != nil && len(digest) == sha256.Size*2 {
		b.subscriptionCache.invalidate(digest)
	}
}

func (c *subscriptionCache) invalidate(digest string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revokedDuringRefresh != nil {
		if _, known := c.revokedDuringRefresh[digest]; known || len(c.revokedDuringRefresh) < 1024 {
			c.revokedDuringRefresh[digest] = struct{}{}
		} else {
			c.revocationOverflow = true
		}
	}
	entries := make(map[string]cachedSubscription, len(c.entries))
	removed := false
	for k, v := range c.entries {
		if len(k) >= 64 && k[:64] == digest {
			removed = true
			continue
		}
		entries[k] = v
	}
	if !removed {
		return
	}
	// Reject any in-flight bulk response based on the older authorization.
	c.generation++
	if c.replaceLocked(entries) != nil {
		c.entries = entries
	}
}

// Refresh fetches a complete set, so a revoked token disappears even if nobody downloads it.
func (b *Bot) refreshSubscriptionCache(ctx context.Context) error {
	if b.subscriptionCache == nil {
		return nil
	}
	c := b.subscriptionCache
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	c.mu.Lock()
	generation := c.generation
	c.revokedDuringRefresh = make(map[string]struct{})
	c.revocationOverflow = false
	c.mu.Unlock()
	defer func() { c.mu.Lock(); c.revokedDuringRefresh = nil; c.revocationOverflow = false; c.mu.Unlock() }()
	req, err := http.NewRequestWithContext(ctx, "GET", b.adminAPIURL+"/v1/subscriptions/cache", nil)
	if err != nil {
		return errors.New("subscription cache upstream unavailable")
	}
	req.Header.Set("Authorization", "Bearer "+b.adminAPIToken)
	response, err := (&http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(
		req,
	)
	if err != nil {
		return errors.New("subscription cache upstream unavailable")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != 200 {
		return fmt.Errorf("subscription cache upstream status %d", response.StatusCode)
	}
	var snapshot subscriptionCacheSnapshot
	data, readErr := io.ReadAll(io.LimitReader(response.Body, maxSubscriptionCacheSize+1))
	if readErr != nil || len(data) > maxSubscriptionCacheSize {
		return errors.New("subscription cache response too large")
	}
	if err = json.Unmarshal(data, &snapshot); err != nil || snapshot.Version != 1 || snapshot.Revision < 0 {
		return errors.New("invalid subscription cache response")
	}
	if !validSubscriptionMetadataGeneration(snapshot) {
		return errors.New("invalid subscription cache response")
	}
	now := time.Now()
	for _, entry := range snapshot.Entries {
		if !validSubscriptionTime(entry.ConfirmedAt, now) {
			return errors.New("subscription cache upstream stale")
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revisionPending || snapshot.Revision != c.revision {
		return errors.New("subscription cache revision mismatch")
	}
	if generation != c.generation {
		return errors.New("subscription cache refresh superseded by revocation")
	}
	if c.revocationOverflow {
		return errors.New("subscription cache refresh exceeded revocation bound")
	}
	for key := range snapshot.Entries {
		if len(key) >= 64 {
			if _, revoked := c.revokedDuringRefresh[key[:64]]; revoked {
				delete(snapshot.Entries, key)
			}
		}
	}
	previousPolicy := c.happDefaultJSON
	previousExitPing := c.happExitPing
	c.happDefaultJSON = snapshot.HappDefaultJSON
	c.happExitPing = snapshot.HappExitPing
	if err := c.replaceLocked(snapshot.Entries); err != nil {
		c.happDefaultJSON = previousPolicy
		c.happExitPing = previousExitPing
		return err
	}
	return nil
}

// Entries and policy must come from one admin API snapshot. This also lets
// pre-feature snapshots load as disabled without carrying stray new headers.
func validSubscriptionMetadataGeneration(snapshot subscriptionCacheSnapshot) bool {
	providerID := ""
	for _, entry := range snapshot.Entries {
		gotID := entry.Headers["providerid"]
		gotPing := entry.Headers["ping-type"]
		gotURL := entry.Headers["check-url-via-proxy"]
		if !snapshot.HappExitPing {
			if gotID != "" || gotPing != "" || gotURL != "" {
				return false
			}
			continue
		}
		if gotID == "" || gotPing != "proxy-head" || gotURL != config.ExitPingURL {
			return false
		}
		if providerID == "" {
			providerID = gotID
		} else if providerID != gotID {
			return false
		}
	}
	return true
}

func subscriptionCacheFailureReason(err error) string {
	if err == nil {
		return "none"
	}
	message := err.Error()
	switch {
	case message == "subscription cache upstream unavailable":
		return "upstream_unavailable"
	case strings.HasPrefix(message, "subscription cache upstream status "):
		status, parseErr := strconv.Atoi(strings.TrimPrefix(message, "subscription cache upstream status "))
		if parseErr == nil && status >= 100 && status <= 599 {
			return "upstream_http_" + strconv.Itoa(status)
		}
		return "upstream_http_error"
	case message == "subscription cache response too large":
		return "response_too_large"
	case message == "invalid subscription cache response":
		return "invalid_response"
	case message == "subscription cache upstream stale":
		return "upstream_stale"
	case message == "subscription cache revision mismatch":
		return "revision_mismatch"
	case message == "subscription cache refresh superseded by revocation":
		return "superseded_by_revocation"
	case message == "subscription cache refresh exceeded revocation bound":
		return "revocation_bound"
	case message == "subscription cache too large":
		return "cache_too_large"
	default:
		// Cache persistence errors can contain filesystem paths; log only a class.
		return "cache_persist_failed"
	}
}

func (b *Bot) StartSubscriptionCacheWorker(ctx context.Context) {
	revisionChanged := make(chan struct{}, 1)
	if b.subscriptionCache != nil {
		go b.watchSubscriptionCacheRevision(ctx, revisionChanged)
	}
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		var refreshAt, logAt time.Time
		for {
			c, cancel := context.WithTimeout(ctx, 15*time.Second)
			err := b.syncReissueCache(c)
			if err == nil && !time.Now().Before(refreshAt) {
				err = b.refreshSubscriptionCache(c)
				refreshAt = time.Now().Add(30 * time.Second)
			}
			cancel()
			if err != nil && ctx.Err() == nil && !time.Now().Before(logAt) {
				if b.log != nil {
					b.log.Warn("subscription cache refresh unavailable", "reason", subscriptionCacheFailureReason(err))
				}
				logAt = time.Now().Add(30 * time.Second)
			}
			select {
			case <-ctx.Done():
				return
			case <-revisionChanged:
				refreshAt = time.Time{}
			case <-ticker.C:
			}
		}
	}()
}

// Poll independently of the bulk export so a revision can fence a slow refresh.
func (b *Bot) watchSubscriptionCacheRevision(ctx context.Context, changed chan<- struct{}) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var logAt time.Time
	for {
		pollCtx, cancel := context.WithTimeout(ctx, time.Second)
		updated, err := b.syncSubscriptionCacheRevision(pollCtx)
		cancel()
		if updated {
			select {
			case changed <- struct{}{}:
			default:
			}
		}
		if err != nil && ctx.Err() == nil && !time.Now().Before(logAt) {
			if b.log != nil {
				b.log.Warn("subscription cache revision unavailable", "reason", subscriptionCacheFailureReason(err))
			}
			logAt = time.Now().Add(30 * time.Second)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (b *Bot) syncSubscriptionCacheRevision(ctx context.Context) (bool, error) {
	c := b.subscriptionCache
	if c == nil {
		return false, nil
	}
	var reply struct {
		Revision *int64 `json:"revision"`
	}
	status, err := b.relayJSON(ctx, http.MethodGet, "/v1/subscriptions/cache/revision", nil, &reply)
	if err != nil {
		if status != 0 {
			return false, fmt.Errorf("subscription cache upstream status %d", status)
		}
		return false, errors.New("subscription cache upstream unavailable")
	}
	if status != http.StatusOK || reply.Revision == nil || *reply.Revision < 0 {
		return false, errors.New("invalid subscription cache response")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revision != *reply.Revision {
		c.generation++
		c.revision = *reply.Revision
		// Stop serving the earlier bodies even if the disk write has to be retried.
		c.entries = map[string]cachedSubscription{}
		c.revisionPending = true
	}
	if !c.revisionPending {
		return false, nil
	}
	if err := c.replaceLocked(c.entries); err != nil {
		return false, err
	}
	return true, nil
}

func (b *Bot) subscriptionFallbackKey(token string, r *http.Request) (string, error) {
	enabled := false
	if b.subscriptionCache != nil {
		b.subscriptionCache.mu.RLock()
		enabled = b.subscriptionCache.happDefaultJSON
		b.subscriptionCache.mu.RUnlock()
	}
	format, err := config.ResolveSubscriptionFormat(r.URL.Query().Get("format"), r.URL.Query().Get("transport"), r.UserAgent(), enabled)
	if err != nil {
		return "", err
	}
	return subscriptionCacheKey(token, config.SubscriptionCacheQuery(format, r.URL.Query().Get("transport"))), nil
}

// Select policy and body from the same generation; a concurrent refresh cannot
// combine an old default with a new representation.
func (b *Bot) serveSubscriptionFallback(w http.ResponseWriter, _ string, token string, r *http.Request) bool {
	if r.URL.Query().Get("preview") != "" || b.subscriptionCache == nil {
		return false
	}
	c := b.subscriptionCache
	c.mu.RLock()
	format, err := config.ResolveSubscriptionFormat(
		r.URL.Query().Get("format"),
		r.URL.Query().Get("transport"),
		r.UserAgent(),
		c.happDefaultJSON,
	)
	if err != nil {
		c.mu.RUnlock()
		return false
	}
	key := subscriptionCacheKey(token, config.SubscriptionCacheQuery(format, r.URL.Query().Get("transport")))
	v, ok := c.entries[key]
	if !ok && !c.happDefaultJSON {
		// Old URI-only snapshots remain readable until their original expiry.
		query := url.Values{"format": r.URL.Query()["format"], "transport": r.URL.Query()["transport"]}.Encode()
		v, ok = c.entries[subscriptionCacheKey(token, query)]
	}
	valid := ok && validSubscriptionTime(v.ConfirmedAt, time.Now())
	c.mu.RUnlock()
	if !valid {
		return false
	}
	for key, value := range v.Headers {
		w.Header().Set(key, value)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Vary", "User-Agent")
	w.Header().Set("X-Ultra-State", "cached")
	b.setSubscriptionSupportURL(w.Header())
	subscriptionmeta.MarkStale(w.Header(), v.ConfirmedAt)
	_, _ = w.Write(v.Body)
	return true
}

// A reissue may commit only after the bot durably removed its old offline
// fallback. Pending jobs are excluded from cache exports, so refresh cannot
// resurrect that token while the long history migration is running.
func (b *Bot) syncReissueCache(ctx context.Context) error {
	var pending []db.ReissueRevocation
	if _, err := b.relayJSON(ctx, http.MethodGet, "/v1/member-reissues/cache-revocations", nil, &pending); err != nil {
		return err
	}
	for _, job := range pending {
		if b.subscriptionCache != nil {
			c := b.subscriptionCache
			c.mu.Lock()
			entries := make(map[string]cachedSubscription, len(c.entries))
			for key, entry := range c.entries {
				if !strings.HasPrefix(key, job.Digest+"?") {
					entries[key] = entry
				}
			}
			c.generation++
			err := c.replaceLocked(entries)
			c.mu.Unlock()
			if err != nil {
				return err
			}
		}
		if _, err := b.relayJSON(ctx, http.MethodPost, "/v1/member-reissues/"+job.OperationID+"/cache-invalidated", nil, nil); err != nil {
			return err
		}
	}
	return nil
}
