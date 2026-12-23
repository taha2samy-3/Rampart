package connectors_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/connectors"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/store"
)

// mailbox is a mail server that keeps the last message.
func mailbox(t *testing.T) (port int, last func() []byte) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	got := make(chan []byte, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				rd := bufio.NewReader(c)
				say := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
				say("220 mail")
				for {
					line, err := rd.ReadString('\n')
					if err != nil {
						return
					}
					switch strings.ToUpper(strings.TrimSpace(line)) {
					case "DATA":
						say("354 go on")
						var b bytes.Buffer
						for {
							l, err := rd.ReadString('\n')
							if err != nil || l == ".\r\n" {
								break
							}
							b.WriteString(strings.TrimPrefix(l, "."))
						}
						got <- b.Bytes()
						say("250 ok")
					case "QUIT":
						say("221 bye")
						return
					default:
						say("250 ok")
					}
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, func() []byte {
		select {
		case b := <-got:
			return b
		case <-time.After(5 * time.Second):
			t.Fatal("no mail came")
			return nil
		}
	}
}

// filed is a store that has one report.
type filed struct {
	*ingest.MemoryStore
	id  uuid.UUID
	pdf []byte
}

func (f filed) ReportFile(_ context.Context, _, id uuid.UUID) (*domain.Report, []byte, error) {
	if id != f.id {
		return nil, nil, store.ErrNotFound
	}
	return &domain.Report{ID: id, To: time.Date(2026, 12, 1, 7, 0, 0, 0, time.UTC)}, f.pdf, nil
}

// D241: the mail about a report has the file, the queue has only its id, and the other connectors get a link.
func TestReportMail(t *testing.T) {
	ctx := context.Background()
	port, last := mailbox(t)
	tenant := uuid.New()
	st := filed{ingest.NewMemoryStore(), uuid.New(), bytes.Repeat([]byte("%PDF-\x00\xff."), 9000)}
	for _, c := range []domain.Connector{
		{Name: "mail", Type: domain.ConnectorTypeEmail, Spec: domain.ConnectorSpec{Type: domain.ConnectorTypeEmail,
			Email:   &domain.EmailConnectorConfig{SMTP: domain.EmailSMTPConfig{Host: "127.0.0.1", Port: port, TLSMode: domain.EmailTLSModeInsecure}, From: "rampart@example.com", To: []string{"ciso@example.com", "cto@example.com"}},
			Routing: &domain.NotificationRoutingRule{MinSeverity: "critical"}}},
		{Name: "hook", Type: domain.ConnectorTypeWebhook, Spec: domain.ConnectorSpec{Type: domain.ConnectorTypeWebhook, Webhook: &domain.WebhookConnectorConfig{URL: "https://hooks.example.com/x", Format: "raw"}}},
		{Name: "unasked", Type: domain.ConnectorTypeWebhook, Spec: domain.ConnectorSpec{Type: domain.ConnectorTypeWebhook, Webhook: &domain.WebhookConnectorConfig{URL: "https://hooks.example.com/y", Format: "raw"}}},
	} {
		if err := st.SaveConnector(ctx, tenant, c); err != nil {
			t.Fatal(err)
		}
	}
	local := &domain.PlatformSSRFAllowlist{AllowedHosts: []string{"127.0.0.1"}, AllowedCIDRs: []*net.IPNet{{IP: net.ParseIP("127.0.0.1").To4(), Mask: net.CIDRMask(32, 32)}}, AllowLoopback: true}
	router := connectors.NewNotificationRouterWithConfig(st, nil, connectors.NewSafeClientWithConfig(connectors.SafeClientConfig{Allowlist: local, AllowLoopback: true}), connectors.RouterConfig{PublicURL: "https://rampart.example.com"})
	q := &fakeDeliveryQueue{}
	router.SetDeliveryQueue(q)
	n := &domain.Notification{ID: uuid.New(), Kind: domain.NotifyReport, Title: "تقرير الأمان\r\nBcc: x@evil.example", Body: "It is ready.", Link: "/reports", CreatedAt: time.Now()}
	if errs := router.RouteReport(ctx, tenant, n, st.id, []string{"mail", "hook"}); len(errs) != 0 {
		t.Fatal(errs)
	}
	if len(q.jobs) != 2 {
		t.Fatalf("%d messages, not one for each connector that is named", len(q.jobs))
	}
	for _, j := range q.jobs {
		if len(j.msg) > 2000 || !strings.Contains(string(j.msg), st.id.String()) {
			t.Errorf("the queue holds %d bytes for %s", len(j.msg), j.connector)
		}
	}
	send := func(id string) error {
		var msg connectors.NotificationMessage
		if err := json.Unmarshal(q.jobs[0].msg, &msg); err != nil {
			t.Fatal(err)
		}
		msg.ReportID = id
		return router.Deliver(ctx, tenant, "mail", msg)
	}
	if err := send(st.id.String()); err != nil {
		t.Fatal(err)
	}
	raw := last()
	for _, l := range bytes.Split(raw, []byte("\r\n")) {
		if len(l) > 998 {
			t.Fatalf("a line of %d characters", len(l))
		}
	}
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	subject, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if !strings.HasPrefix(subject, "تقرير الأمان") || m.Header.Get("Bcc") != "" || m.Header.Get("To") != "ciso@example.com, cto@example.com" {
		t.Errorf("subject %q, headers %v", subject, m.Header)
	}
	_, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	parts := multipart.NewReader(m.Body, params["boundary"])
	read := func() (*multipart.Part, []byte) {
		t.Helper()
		p, err := parts.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, p))
		if err != nil {
			t.Fatal(err)
		}
		return p, b
	}
	if _, text := read(); !strings.Contains(string(text), "It is ready.") || !strings.Contains(string(text), "https://rampart.example.com/reports") {
		t.Errorf("text %q", text)
	}
	if p, file := read(); p.FileName() != "security-report-2026-12-01.pdf" || p.Header.Get("Content-Type") != "application/pdf" || !bytes.Equal(file, st.pdf) {
		t.Errorf("file %q, %d bytes", p.FileName(), len(file))
	}
	if _, err := parts.NextPart(); err != io.EOF {
		t.Errorf("something follows the file: %v", err)
	}
	// One that was deleted since is given up, not tried again and again.
	if err := send(uuid.NewString()); !errors.Is(err, connectors.ErrConnectorGone) {
		t.Errorf("a report that is gone: %v", err)
	}
}
