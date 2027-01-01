package connectors

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/textproto"
	"os"

	"rampart/internal/domain"
	"rampart/internal/integrations/declarative"
	"rampart/internal/store"
)

// StatusError is the HTTP status of an answer that did not take the message.
type StatusError int

func (e StatusError) Error() string { return fmt.Sprintf("status %d", int(e)) }

// ErrCredentials says that a connector's secret is missing or that the service does not take it.
var ErrCredentials = errors.New("the credentials were not accepted")

// slackError is an answer of the Slack API, which refuses with status 200 and a word.
func slackError(code string) error {
	switch code {
	case "invalid_auth", "not_authed", "account_inactive", "token_revoked", "token_expired", "no_permission", "missing_scope":
		return fmt.Errorf("%w: %s", ErrCredentials, code)
	}
	return fmt.Errorf("%w: %s", errRefused, code)
}

var errRefused = errors.New("refused")

// SendReason sorts the error of a delivery into what a member may read (D267). The text of the error can hold an address or a secret.
func SendReason(err error) string {
	var (
		status  StatusError
		answer  declarative.AnswerError
		mail    *textproto.Error
		dns     *net.DNSError
		op      *net.OpError
		timeout interface{ Timeout() bool }
	)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrCredentials):
		return domain.SendCredentials
	case errors.As(err, &status):
		return statusReason(int(status))
	case errors.As(err, &answer):
		return statusReason(int(answer))
	case errors.As(err, &mail):
		if mail.Code == 530 || mail.Code == 534 || mail.Code == 535 || mail.Code == 538 { // RFC 4954 section 6
			return domain.SendCredentials
		}
		return domain.SendRefused
	case errors.Is(err, errRefused):
		return domain.SendRefused
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return domain.SendTimedOut
	case errors.As(err, &dns): // before the guard, which refuses a name that does not resolve
		return domain.SendNotReachable
	case errors.Is(err, ErrSSRFDialBlocked), errors.Is(err, domain.ErrSSRFBlocked), errors.Is(err, declarative.ErrEgress):
		return domain.SendNotAllowed
	case errors.As(err, &op):
		return domain.SendNotReachable
	}
	return domain.SendOther
}

func statusReason(code int) string {
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusProxyAuthRequired:
		return domain.SendCredentials
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		return domain.SendTimedOut
	case http.StatusBadGateway, http.StatusServiceUnavailable:
		return domain.SendNotReachable
	}
	return domain.SendRefused
}

// secretMissing marks the error of a secret that is not there. One that could not be read, because the database did not answer, is not that.
func secretMissing(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	return err
}
