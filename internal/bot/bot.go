// Package bot implements the Telegram bot and Mini App HTTP server for ultra-relay administration.
//
// The bot runs on the bridge server using long polling (no webhook required).
// Admins authenticate via /start <invite_token>; subsequent interactions use
// Telegram Mini App with initData HMAC validation.
package bot

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"

	"github.com/NikitaDmitryuk/ultra/internal/adminapi"
	"github.com/NikitaDmitryuk/ultra/internal/db"
)

// Bot orchestrates long polling and the Mini App HTTP server.
type Bot struct {
	diagnosticSends     diagnosticSendState
	self                atomic.Pointer[telegramUser]
	telegramLastSuccess atomic.Int64
	subscriptionCache   *subscriptionCache
	databaseReady       func(context.Context) bool
	memberships         membershipCache
	picker              memberPicker
	api                 *http.Client
	botToken            string
	adminRepo           botAdminRepo
	teleRepo            *db.TelegramRepo
	leakRepo            leakSummaryRepo
	alertsTele          alertsTeleRepo
	msgSender           messageSender
	miniAppURL          string // public HTTPS URL of the Mini App (e.g. https://bot.example.com:8444)

	// Admin API proxy settings (ultra-relay admin HTTP API on loopback)
	adminAPIURL           string
	adminAPIToken         string
	happAcceptanceFile    string
	happAcceptanceUACount atomic.Uint32

	log *slog.Logger
}

// New creates a Bot connected to the Telegram Bot API.
// adminAPIURL is the base URL of the ultra-relay admin API (e.g. "http://127.0.0.1:8443").
// miniAppURL is the public HTTPS URL serving the embedded web frontend.
func New(
	botToken, adminAPIURL, adminAPIToken, miniAppURL string,
	adminRepo botAdminRepo,
	teleRepo *db.TelegramRepo,
	log *slog.Logger,
) (*Bot, error) {
	if botToken == "" {
		return nil, fmt.Errorf("bot: empty bot token")
	}
	if log == nil {
		log = slog.Default()
	}
	client := &http.Client{Timeout: 60 * time.Second}
	if socks := os.Getenv("ULTRA_BOT_TELEGRAM_SOCKS5"); socks != "" {
		var err error
		client, err = telegramHTTPClient(socks)
		if err != nil {
			return nil, err
		}
	}
	// Construction is entirely local: Telegram can be unavailable at startup.
	bot := &Bot{
		happAcceptanceFile: os.Getenv("ULTRA_HAPP_ACCEPTANCE_FILE"),
		api:                client,
		botToken:           botToken,
		adminRepo:          adminRepo,
		teleRepo:           teleRepo,
		leakRepo:           teleRepo,
		alertsTele:         teleRepo,
		miniAppURL:         miniAppURL,
		adminAPIURL:        adminAPIURL,
		adminAPIToken:      adminAPIToken,
		log:                log,
	}
	return bot, nil
}

// RunPolling starts Telegram long polling and blocks until ctx is cancelled.
func (b *Bot) RunPolling(ctx context.Context) error {
	for attempt := 0; ctx.Err() == nil; attempt++ {
		var self telegramUser
		if err := b.telegramJSON(ctx, "getMe", nil, &self); err == nil {
			b.self.Store(&self)
			go b.retryMiniAppMenuButton(ctx)
			if b.subscriptionCache != nil && validBotUsername(self.UserName) {
				if err := b.subscriptionCache.setBotUsername(self.UserName); err != nil {
					b.log.Warn("bot username cache unavailable")
				}
			}
			return b.runMemberPolling(ctx)
		}
		if !waitTelegramRetry(ctx, retryDelay(attempt, 0)) {
			break
		}
	}
	return ctx.Err()
}

func (b *Bot) retryMiniAppMenuButton(ctx context.Context) {
	retryMiniAppMenuButton(ctx, b.setMiniAppMenuButton, waitTelegramRetry, func() {
		b.log.Warn("mini app menu button update failed")
	})
}

func retryMiniAppMenuButton(
	ctx context.Context,
	set func(context.Context) error,
	wait func(context.Context, time.Duration) bool,
	logFailure func(),
) {
	for attempt := 0; ctx.Err() == nil; attempt++ {
		err := set(ctx)
		if err == nil {
			return
		}
		if ctx.Err() != nil {
			return
		}
		retryAfter, terminal := telegramFailure(err)
		logFailure()
		if terminal || !wait(ctx, retryDelay(attempt, retryAfter)) {
			return
		}
	}
}

func (b *Bot) telegramSelf() telegramUser {
	if self := b.self.Load(); self != nil {
		return *self
	}
	return telegramUser{}
}

// Handler returns an http.Handler serving the Mini App API and embedded frontend.
// Call this to register routes on your HTTP server.
func (b *Bot) Handler() http.Handler {
	mux := http.NewServeMux()
	b.registerMiniAppRoutes(mux)
	b.registerHealthRoutes(mux)
	handler := observeMiniAppActions(b.log, mux)
	normal := withTimeout(30*time.Second, handler)
	downloads := withTimeout(adminapi.DiagnosticsDownloadTimeout, handler)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isDiagnosticDownload(r) || isDiagnosticSend(r) {
			downloads.ServeHTTP(w, r)
			return
		}
		normal.ServeHTTP(w, r)
	})
}

func withTimeout(d time.Duration, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), d)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func telegramHTTPClient(socksAddr string) (*http.Client, error) {
	if _, _, err := net.SplitHostPort(socksAddr); err != nil {
		return nil, fmt.Errorf("bot: invalid Telegram proxy address")
	}
	dialer, err := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
	if err != nil {
		return nil, fmt.Errorf("bot: socks5 dialer: %w", err)
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if ctxDialer, ok := dialer.(proxy.ContextDialer); ok {
				return ctxDialer.DialContext(ctx, network, addr)
			}
			return dialer.Dial(network, addr)
		},
	}
	return &http.Client{Transport: transport, Timeout: 60 * time.Second}, nil
}
