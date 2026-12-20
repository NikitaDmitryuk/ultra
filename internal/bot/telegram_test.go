package bot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func telegramTestResponse(body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func TestTelegramCommandParsing(t *testing.T) {
	for _, tc := range []struct {
		name, text    string
		entity        telegramMessageEntity
		command, args string
	}{
		{"plain", "/start", telegramMessageEntity{"bot_command", 0, 6}, "start", ""},
		{"mention", "/start@ultra_bot токен 😀", telegramMessageEntity{"bot_command", 0, 16}, "start", "токен 😀"},
		{"separator", "/foo-bar baz", telegramMessageEntity{"bot_command", 0, 4}, "foo", "bar baz"},
		{"offset", "x/start", telegramMessageEntity{"bot_command", 1, 6}, "", ""},
		{"wrong type", "/start", telegramMessageEntity{"mention", 0, 6}, "", ""},
		{"oversized", "/start", telegramMessageEntity{"bot_command", 0, 1000}, "", ""},
		{"negative", "/start", telegramMessageEntity{"bot_command", 0, -1}, "", ""},
		{"empty", "", telegramMessageEntity{"bot_command", 0, 1}, "", ""},
		{"missing slash", "start!", telegramMessageEntity{"bot_command", 0, 6}, "", ""},
		{"surrogate", "/😀", telegramMessageEntity{"bot_command", 0, 3}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &telegramMessage{Text: tc.text, Entities: []telegramMessageEntity{tc.entity}}
			if m.Command() != tc.command || m.CommandArguments() != tc.args || m.IsCommand() != (tc.command != "") {
				t.Fatalf("got command=%q args=%q is_command=%v", m.Command(), m.CommandArguments(), m.IsCommand())
			}
		})
	}
	var m *telegramMessage
	if m.IsCommand() || m.Command() != "" || m.CommandArguments() != "" {
		t.Fatal("nil message parsed as command")
	}
}

func TestMiniAppMenuButtonTargetsAppRoute(t *testing.T) {
	b := &Bot{botToken: "synthetic", miniAppURL: "https://example.com", log: slog.Default()}
	b.api = &http.Client{Transport: reliabilityRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost || r.URL.Path != "/botsynthetic/setChatMenuButton" {
			t.Fatalf("unexpected Telegram request: %s %s", r.Method, r.URL.Path)
		}
		var request telegramSetChatMenuButton
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		if request.MenuButton.Type != "web_app" || request.MenuButton.Text != "Открыть приложение" ||
			request.MenuButton.WebApp.URL != "https://example.com/app" {
			t.Fatalf("unexpected menu button: %#v", request.MenuButton)
		}
		return telegramTestResponse(`{"ok":true,"result":true}`), nil
	})}
	if err := b.setMiniAppMenuButton(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestMiniAppMenuButtonSkipsEmptyBaseURL(t *testing.T) {
	b := &Bot{botToken: "synthetic", log: slog.Default()}
	if err := b.setMiniAppMenuButton(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestMiniAppMenuButtonRetryUsesTelegramRetryAfter(t *testing.T) {
	calls, waits, warnings := 0, 0, 0
	var delay time.Duration
	retryMiniAppMenuButton(
		context.Background(),
		func(context.Context) error {
			calls++
			if calls == 1 {
				return telegramAPIError{Code: 429, ResponseParameters: telegramResponseParameters{RetryAfter: 7}}
			}
			return nil
		},
		func(_ context.Context, d time.Duration) bool {
			waits++
			delay = d
			return true
		},
		func() { warnings++ },
	)
	if calls != 2 || waits != 1 || delay != 7*time.Second || warnings != 1 {
		t.Fatalf("unexpected retry calls=%d waits=%d delay=%s warnings=%d", calls, waits, delay, warnings)
	}
}

func TestMiniAppMenuButtonRetryStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls, waits := 0, 0
	retryMiniAppMenuButton(
		ctx,
		func(context.Context) error {
			calls++
			return errors.New("temporary failure")
		},
		func(context.Context, time.Duration) bool {
			waits++
			cancel()
			return false
		},
		func() {},
	)
	if calls != 1 || waits != 1 {
		t.Fatalf("retry ignored cancellation: calls=%d waits=%d", calls, waits)
	}
}

func TestTelegramLegacySendsUseJSONAndContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type marker struct{}
	ctx = context.WithValue(ctx, marker{}, "caller")
	var messages []telegramSendMessage
	b := &Bot{botToken: "synthetic", miniAppURL: "https://example.com", adminRepo: &fakeAdminLister{}, log: slog.Default()}
	b.api = &http.Client{Transport: reliabilityRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != "POST" || r.URL.Path != "/botsynthetic/sendMessage" || r.Header.Get("Content-Type") != "application/json" {
			t.Fatal("wrong send method")
		}
		deadline, ok := r.Context().Deadline()
		if !ok || time.Until(deadline) > 8*time.Second || r.Context().Value(marker{}) != "caller" {
			t.Fatal("caller context or send deadline lost")
		}
		var msg telegramSendMessage
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			t.Fatal(err)
		}
		messages = append(messages, msg)
		return telegramTestResponse(`{"ok":true,"result":{"text":"delivered"}}`), nil
	})}
	b.reply(ctx, 42, "hello")
	b.sendAppButton(ctx, 42)
	b.sendMemberButton(ctx, 42)
	b.handleAddAdmin(ctx, &telegramMessage{Chat: &telegramChat{ID: 42}, From: &telegramUser{ID: 42}})
	if len(messages) != 4 {
		t.Fatalf("got %d sends", len(messages))
	}
	for _, msg := range messages {
		if msg.ChatID != 42 {
			t.Fatal("recipient lost")
		}
	}
	if messages[0].Text != "hello" || messages[0].ParseMode != "" || messages[0].ReplyMarkup != nil {
		t.Fatal("plain reply changed")
	}
	for i, suffix := range []string{"/app", "/member"} {
		markup := messages[i+1].ReplyMarkup.(map[string]any)
		button := markup["inline_keyboard"].([]any)[0].([]any)[0].(map[string]any)
		if button["web_app"].(map[string]any)["url"] != "https://example.com"+suffix {
			t.Fatal("WebApp destination changed")
		}
	}
	if messages[3].ParseMode != "Markdown" || !strings.Contains(messages[3].Text, "`/start ") {
		t.Fatal("admin invite Markdown lost")
	}
}

func TestTelegramHTTPSafetyAndErrors(t *testing.T) {
	for _, tc := range []struct {
		name, body   string
		transportErr bool
		code, retry  int
	}{
		{"rate limit", `{"ok":false,"error_code":429,"description":"synthetic-private-token","parameters":{"retry_after":73}}`, false, 429, 73},
		{"forbidden", `{"ok":false,"error_code":403}`, false, 403, 0},
		{"unauthorized", `{"ok":false,"error_code":401}`, false, 401, 0},
		{"malformed", `synthetic-private-token`, false, 0, 0},
		{"bad result", `{"ok":true,"result":{"id":"synthetic-private-token"}}`, false, 0, 0},
		{"oversized", `{"ok":true,"result":{"padding":"` + strings.Repeat("x", 2<<20) + `"}}`, false, 0, 0},
		{"trailing overflow", `{"ok":true,"result":{}}` + strings.Repeat(" ", 2<<20), false, 0, 0},
		{"transport", "", true, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &Bot{
				botToken: "synthetic-private-token",
				api: &http.Client{Transport: reliabilityRoundTrip(func(r *http.Request) (*http.Response, error) {
					if tc.transportErr {
						return nil, fmt.Errorf("request %s: synthetic-private-token", r.URL)
					}
					return telegramTestResponse(tc.body), nil
				})},
			}
			var user telegramUser
			err := b.telegramJSON(context.Background(), "getMe", nil, &user)
			if err == nil || strings.Contains(err.Error(), "synthetic-private-token") || strings.Contains(err.Error(), "https://") {
				t.Fatalf("unsafe or missing error: %v", err)
			}
			if tc.code != 0 {
				var apiErr telegramAPIError
				if !errors.As(err, &apiErr) || apiErr.Code != tc.code {
					t.Fatalf("API error lost: %v", err)
				}
				after, terminal := telegramFailure(err)
				if after != tc.retry || terminal != (tc.code == 403) {
					t.Fatalf("classification changed: retry=%d terminal=%v", after, terminal)
				}
			}
		})
	}
}

func TestTelegramRequestsCancelInFlight(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	b := &Bot{api: &http.Client{Transport: reliabilityRoundTrip(func(r *http.Request) (*http.Response, error) {
		cancel()
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}}
	if err := b.telegramJSON(ctx, "sendMessage", newTelegramMessage(42, "hi"), nil); err == nil || ctx.Err() == nil {
		t.Fatal("request ignored cancellation")
	}
}

func TestTelegramPollingOffsetsFiltersAndSequentialDispatch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	polls := 0
	var calls []string
	b := &Bot{log: slog.Default()}
	b.api = &http.Client{Transport: reliabilityRoundTrip(func(r *http.Request) (*http.Response, error) {
		method := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		calls = append(calls, method)
		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		if method == "sendMessage" {
			if request["chat_id"] != float64(42) || !strings.HasPrefix(request["text"].(string), "Команды:") {
				t.Fatal("command dispatch changed")
			}
			return telegramTestResponse(`{"ok":true,"result":{}}`), nil
		}
		if method != "getUpdates" {
			t.Fatalf("unexpected method %s", method)
		}
		if request["timeout"] != float64(25) || !reflect.DeepEqual(request["allowed_updates"], []any{"message", "callback_query"}) {
			t.Fatal("poll filters changed")
		}
		polls++
		if polls == 1 {
			if request["offset"] != float64(0) {
				t.Fatal("initial offset changed")
			}
			return telegramTestResponse(`{"ok":true,"result":[
			{"update_id":10,"message":{"chat":{"id":42,"type":"private"},"from":{"id":42},"text":"/help@ultra_bot","entities":[{"type":"bot_command","offset":0,"length":15}]}},
			{"update_id":11,"message":{"chat":"malformed"}},
			{"update_id":12,"message":{"chat":{"type":"group"},"from":{"id":42},"text":"/help","entities":[{"type":"bot_command","offset":0,"length":5}]}},
			{"update_id":13,"edited_message":{}},
			{"update_id":14,"message":{"chat":{"id":42,"type":"private"},"from":{"id":42},"text":"/help","entities":[{"type":"bot_command","offset":0,"length":5}]}}
			]}`), nil
		}
		if request["offset"] != float64(15) {
			t.Fatal("offset failed to advance over ignored update")
		}
		cancel()
		return nil, ctx.Err()
	})}
	if err := b.runMemberPolling(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("polling did not cancel: %v", err)
	}
	if !reflect.DeepEqual(calls, []string{"getUpdates", "sendMessage", "sendMessage", "getUpdates"}) {
		t.Fatalf("dispatch was not sequential: %v", calls)
	}
}

func TestTelegramPollingSharedPayloadsAndCallbacks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls []string
	b := &Bot{adminRepo: &fakeAdminLister{}, log: slog.Default()}
	b.self.Store(&telegramUser{ID: 99})
	b.picker.pending = map[int64]pickerRequest{
		42: {Kind: "user", ID: 123, Expires: time.Now().Add(time.Minute)},
		43: {Kind: "group", ID: 456, Expires: time.Now().Add(time.Minute)},
	}
	polls := 0
	b.api = &http.Client{Transport: reliabilityRoundTrip(func(r *http.Request) (*http.Response, error) {
		method := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		calls = append(calls, method)
		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		switch method {
		case "getUpdates":
			polls++
			if polls > 1 {
				cancel()
				return nil, ctx.Err()
			}
			return telegramTestResponse(`{"ok":true,"result":[
			{"update_id":1,"message":{"chat":{"id":42,"type":"private"},"from":{"id":42},"users_shared":{"request_id":123,"users":[{"user_id":987,"first_name":"Новый","last_name":"Участник"}]}}},
			{"update_id":2,"message":{"chat":{"id":43,"type":"private"},"from":{"id":43},"chat_shared":{"request_id":456,"chat_id":-100}}},
			{"update_id":3,"callback_query":{"id":"callback-id","from":{"id":42},"message":{"chat":{"id":42,"type":"private"}},"data":"unrelated"}},
			{"update_id":4,"callback_query":{"id":"malformed","data":"vpn_disable:987"}}
			]}`), nil
		case "getChat":
			if request["chat_id"] != float64(-100) {
				t.Fatal("shared group ID lost")
			}
			return telegramTestResponse(`{"ok":true,"result":{"type":"supergroup","title":"Closed group"}}`), nil
		case "getChatMember":
			if request["user_id"] != float64(99) || request["chat_id"] != float64(-100) {
				t.Fatal("group membership identity lost")
			}
			return telegramTestResponse(`{"ok":true,"result":{"status":"administrator"}}`), nil
		case "sendMessage":
			text, _ := request["text"].(string)
			markup := request["reply_markup"].(map[string]any)
			button := markup["inline_keyboard"].([]any)[0].([]any)[0].(map[string]any)
			if request["chat_id"] == float64(42) {
				if !strings.Contains(text, "Новый Участник") || button["callback_data"] != "vpn_confirm:123" {
					t.Fatal("shared user confirmation lost")
				}
			} else if request["chat_id"] != float64(43) || !strings.Contains(text, "Closed group") || button["callback_data"] != "group_confirm:456" {
				t.Fatal("shared group confirmation lost")
			}
			return telegramTestResponse(`{"ok":true,"result":{}}`), nil
		case "answerCallbackQuery":
			if request["callback_query_id"] != "callback-id" {
				t.Fatal("wrong callback acknowledged")
			}
			return telegramTestResponse(`{"ok":true,"result":true}`), nil
		default:
			t.Fatalf("unexpected method %s", method)
			return nil, errors.New("unexpected method")
		}
	})}
	if err := b.runMemberPolling(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if b.picker.pending[42].Target != 987 || b.picker.pending[43].Target != -100 {
		t.Fatal("shared selection not persisted")
	}
	want := []string{"getUpdates", "sendMessage", "getChat", "getChatMember", "sendMessage", "answerCallbackQuery", "getUpdates"}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("unexpected dispatch order: %v", calls)
	}
}

func TestTelegramPollingStartupAndRestart(t *testing.T) {
	t.Setenv("ULTRA_BOT_TELEGRAM_SOCKS5", "")
	b, err := New("synthetic", "", "", "", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		var calls []string
		b.api.Transport = reliabilityRoundTrip(func(r *http.Request) (*http.Response, error) {
			method := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			calls = append(calls, method)
			if method == "getMe" {
				return telegramTestResponse(`{"ok":true,"result":{"id":99,"username":"ultra_bot"}}`), nil
			}
			var request map[string]any
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Fatal(err)
			}
			if method != "getUpdates" || request["offset"] != float64(0) {
				t.Fatal("restart changed initial poll")
			}
			cancel()
			return nil, ctx.Err()
		})
		if err := b.RunPolling(ctx); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		cancel()
		if b.telegramSelf().ID != 99 || b.telegramSelf().UserName != "ultra_bot" ||
			!reflect.DeepEqual(calls, []string{"getMe", "getUpdates"}) {
			t.Fatal("startup identity or polling lost")
		}
	}
}

func TestTelegramSOCKSClientRetainsContextDialer(t *testing.T) {
	client, err := telegramHTTPClient("127.0.0.1:1080")
	if err != nil {
		t.Fatal(err)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.DialContext == nil || client.Timeout != 60*time.Second {
		t.Fatal("custom SOCKS transport or timeout lost")
	}
	if _, err := telegramHTTPClient("invalid"); err == nil {
		t.Fatal("invalid proxy accepted")
	}
}

type telegramTrackedBody struct {
	io.Reader
	read   int
	closed bool
}

func (b *telegramTrackedBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.read += n
	return n, err
}
func (b *telegramTrackedBody) Close() error { b.closed = true; return nil }

func TestTelegramResponseReadsAreBoundedAndClosed(t *testing.T) {
	body := &telegramTrackedBody{Reader: strings.NewReader(strings.Repeat("x", 3<<20))}
	b := &Bot{api: &http.Client{Transport: reliabilityRoundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: body}, nil
	})}}
	if err := b.telegramJSON(context.Background(), "getMe", nil, nil); err == nil {
		t.Fatal("oversized response accepted")
	}
	if body.read != (2<<20)+1 || !body.closed {
		t.Fatalf("unbounded or unclosed body: read=%d closed=%v", body.read, body.closed)
	}
}
