package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Housekeeping windows (docs/23 R1, docs/16 D99). Each table below exists to answer a question for a short time;
// past that, a row answers nothing and only grows the table.
const (
	// QuotaKeep keeps two days of hourly quota windows (D73): the limiter reads only the current hour.
	QuotaKeep = 48 * time.Hour
	// HeldCloseKeep keeps a decided held close for 90 days, so the run page still shows who decided and when.
	HeldCloseKeep = 90 * 24 * time.Hour
	// GateVerdictKeep keeps what the CI gate answered for 90 days after the pipeline last asked (D266).
	GateVerdictKeep = 90 * 24 * time.Hour
	// ComplianceSnapshotKeep keeps the daily compliance readings 400 days: a year of evidence for an annual audit
	// (PCI DSS, SOC 2 Type II), with a month to spare (D102).
	ComplianceSnapshotKeep = 400 * 24 * time.Hour
)

// HousekeepingResult counts what Housekeeping removed, by table.
type HousekeepingResult map[string]int64

// Housekeeping removes rows that no longer serve their purpose from the tables nothing else cleans (docs/23 R1):
// spent federation token ids and webhook delivery ids past their replay window, hourly quota windows past
// QuotaKeep, and held closes decided more than HeldCloseKeep ago. It runs as rampart_system (BYPASSRLS), once
// per retention sweep, under the sweep's advisory lock. Retention being off does not stop it: these rows are not
// tenant data a policy keeps, they are bookkeeping.
func Housekeeping(ctx context.Context, system *pgxpool.Pool, now time.Time) (HousekeepingResult, error) {
	out := HousekeepingResult{}
	if system == nil {
		return out, nil
	}
	for _, q := range []struct {
		table, sql string
		arg        time.Time
	}{
		{"federation_jti", `DELETE FROM federation_jti WHERE expires_at < $1`, now},
		{"webhook_delivery", `DELETE FROM webhook_delivery WHERE expires_at < $1`, now},
		// An assistant's grant that ran out, or whose code nobody came for (D242).
		{"assistant_grant", `DELETE FROM assistant_grant WHERE expires_at < $1 OR code_used_at IS NULL AND code_expires_at < $1`, now},
		// Tokens that ran out or were ended, one for each build (D268). A day is kept, so that the list and the audit log agree on what just ended.
		{"api_token", `DELETE FROM api_token WHERE expires_at < $1 OR revoked_at < $1`, now.Add(-24 * time.Hour)},
		// Sessions that ran out. The newest of each person stays: the People page and SCIM read the provider and the groups of the last sign-in from it.
		{"session", `DELETE FROM session s WHERE s.expires_at < $1 AND EXISTS (SELECT 1 FROM session n
			WHERE n.tenant_id = s.tenant_id AND n.user_id = s.user_id AND (n.created_at, n.id) > (s.created_at, s.id))`, now},
		{"quota_usage", `DELETE FROM quota_usage WHERE window_start < $1`, now.Add(-QuotaKeep)},
		{"held_close", `DELETE FROM held_close WHERE decided_at IS NOT NULL AND decided_at < $1`, now.Add(-HeldCloseKeep)},
		{"gate_verdict", `DELETE FROM gate_verdict WHERE asked_at < $1`, now.Add(-GateVerdictKeep)},
		{"compliance_snapshot", `DELETE FROM compliance_snapshot WHERE day < $1::date`, now.Add(-ComplianceSnapshotKeep)},
	} {
		tag, err := system.Exec(ctx, q.sql, q.arg)
		if err != nil {
			return out, fmt.Errorf("store: housekeeping %s: %w", q.table, err)
		}
		if n := tag.RowsAffected(); n > 0 {
			out[q.table] = n
		}
	}
	return out, nil
}
