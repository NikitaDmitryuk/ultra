package bot

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"
)

// These DTOs describe only the Telegram fields used by the bot. Unknown API
// fields remain forward compatible through encoding/json's normal decoding.
type telegramUser struct {
	ID        int64  `json:"id"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	UserName  string `json:"username"`
}

type telegramChat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
}

type telegramMessage struct {
	From     *telegramUser           `json:"from"`
	Chat     *telegramChat           `json:"chat"`
	Text     string                  `json:"text"`
	Entities []telegramMessageEntity `json:"entities"`
}

type telegramMessageEntity struct {
	Type   string `json:"type"`
	Offset int    `json:"offset"`
	Length int    `json:"length"`
}

type telegramCallbackQuery struct {
	ID      string           `json:"id"`
	From    *telegramUser    `json:"from"`
	Message *telegramMessage `json:"message"`
	Data    string           `json:"data"`
}

type telegramUpdate struct {
	UpdateID int              `json:"update_id"`
	Message  *telegramMessage `json:"message"`
}

// Telegram command entities count UTF-16 code units. Valid command names and
// bot usernames are ASCII, so their byte lengths match those units. Reject
// malformed entities before slicing; arbitrary UTF-8 arguments remain intact.
func (m *telegramMessage) commandEnd() int {
	if m == nil || len(m.Entities) == 0 {
		return 0
	}
	e := m.Entities[0]
	if e.Type != "bot_command" || e.Offset != 0 || e.Length < 2 || e.Length > len(m.Text) || m.Text[0] != '/' {
		return 0
	}
	for _, c := range m.Text[1:e.Length] {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '@' {
			return 0
		}
	}
	return e.Length
}

func (m *telegramMessage) IsCommand() bool { return m.commandEnd() != 0 }

func (m *telegramMessage) Command() string {
	end := m.commandEnd()
	if end == 0 {
		return ""
	}
	command, _, _ := strings.Cut(m.Text[1:end], "@")
	return command
}

func (m *telegramMessage) CommandArguments() string {
	end := m.commandEnd()
	if end == 0 || end == len(m.Text) {
		return ""
	}
	// Omit the separator, preserving the existing command argument semantics.
	_, size := utf8.DecodeRuneInString(m.Text[end:])
	return m.Text[end+size:]
}

type telegramResponseParameters struct {
	RetryAfter int `json:"retry_after"`
}

type telegramAPIError struct {
	Code               int
	ResponseParameters telegramResponseParameters
}

func (e telegramAPIError) Error() string { return "telegram request failed" }

type telegramSendMessage struct {
	ChatID      int64  `json:"chat_id"`
	Text        string `json:"text"`
	ParseMode   string `json:"parse_mode,omitempty"`
	ReplyMarkup any    `json:"reply_markup,omitempty"`
}

type telegramSetChatMenuButton struct {
	MenuButton telegramMenuButton `json:"menu_button"`
}

type telegramMenuButton struct {
	Type   string         `json:"type"`
	Text   string         `json:"text"`
	WebApp telegramWebApp `json:"web_app"`
}

type telegramWebApp struct {
	URL string `json:"url"`
}

func newTelegramMessage(chatID int64, text string) telegramSendMessage {
	return telegramSendMessage{ChatID: chatID, Text: text}
}

func (b *Bot) setMiniAppMenuButton(ctx context.Context) error {
	if strings.TrimSpace(b.miniAppURL) == "" {
		return nil
	}
	request := telegramSetChatMenuButton{
		MenuButton: telegramMenuButton{
			Type:   "web_app",
			Text:   "Открыть приложение",
			WebApp: telegramWebApp{URL: strings.TrimRight(b.miniAppURL, "/") + "/app"},
		},
	}
	var ok bool
	if err := b.telegramJSON(ctx, "setChatMenuButton", request, &ok); err != nil {
		return err
	}
	if !ok {
		return errors.New("telegram menu button was not set")
	}
	return nil
}

func (b *Bot) sendMessage(ctx context.Context, message telegramSendMessage) (telegramMessage, error) {
	if b.msgSender != nil {
		return b.msgSender.Send(ctx, message)
	}
	var result telegramMessage
	err := b.telegramJSON(ctx, "sendMessage", message, &result)
	return result, err
}
