// Package retention removes data whose time is up (docs/01 H7, docs/04 RetentionPolicy, docs/16 D53).
//
// Two kinds of work, with two kinds of rights:
//   - Tenant data (stale occurrences, old resolved findings, run results, old finding keys, raw reports, SBOMs past
//     their per-track count or age, never the newest of a track) is
//     removed per tenant as the application role, under row-level security, in small batches. Each tenant that
//     lost anything gets one audit entry saying what and how much (ISO/IEC 27001:2022 A.8.10 asks for evidence of
//     deletion).
//   - The partitioned logs (finding_event, audit_event) are maintained by the owner role: the next months'
//     partitions are created (D4) and months past retention are dropped whole (D46: nobody deletes audit rows).
package retention

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/objectstore"
	"rampart/internal/schedule"
	"rampart/internal/store"
)

// Store is what the tenant sweep needs, as the application role.
type Store interface {
	PurgeAbsentOccurrences(ctx context.Context, tenantID uuid.UUID, cutoff time.Time) (int64, error)
	PurgeResolvedFindings(ctx context.Context, tenantID uuid.UUID, cutoff time.Time) (int64, error)
	PurgeRunResults(ctx context.Context, tenantID uuid.UUID, cutoff time.Time) (int64, error)
	PurgeKeyAliases(ctx context.Context, tenantID uuid.UUID, cutoff time.Time) (int64, error)
	ExpiredReports(ctx context.Context, tenantID uuid.UUID, abandonedBefore, secretBefore, rawBefore time.Time, limit int) ([]store.ExpiredReport, error)
	MarkReportPurged(ctx context.Context, tenantID, uploadID uuid.UUID, at time.Time) error
	PurgeSBOMs(ctx context.Context, tenantID uuid.UUID, keepPerTrack int, cutoff time.Time) (store.SBOMPurge, error)
	RecordAudit(ctx context.Context, e auth.AuditEvent) error
	// ListPoliciesByKind gives the RetentionPolicies of the tenant and the ClusterRetentionPolicies (D244).
	ListPoliciesByKind(ctx context.Context, tenantID uuid.UUID, kind string) ([]domain.StoredPolicyObject, error)
}

// Tenants lists every tenant (rampart_system).
type Tenants func(ctx context.Context) ([]uuid.UUID, error)

// Sweeper applies the retention of each tenant: the configuration, and what the resources change of it.
type Sweeper struct {
	store   Store
	tenants Tenants
	objects objectstore.Store // nil: no raw reports are stored, so none are removed
	owner   *pgxpool.Pool     // nil: partitions are left to `rampart maintenance` (the Helm CronJob)
	policy  domain.RetentionPolicy
	off     bool // retention.enabled is false: the partitions are kept up, nothing is deleted, whatever a resource says
	log     *slog.Logger
	now     func() time.Time
}

// Off makes a Sweeper delete nothing: it only creates the coming partitions.
func (s *Sweeper) Off() *Sweeper {
	s.off = true
	return s
}

// New returns a Sweeper. The policy, which is the configuration's, must have passed Validate.
func New(st Store, tenants Tenants, objects objectstore.Store, owner *pgxpool.Pool, policy domain.RetentionPolicy, log *slog.Logger) *Sweeper {
	return &Sweeper{store: st, tenants: tenants, objects: objects, owner: owner, policy: policy, log: log,
		now: func() time.Time { return time.Now().UTC() }}
}

// TenantResult says what one tenant lost.
type TenantResult struct {
	Occurrences      int64 `json:"occurrences"`
	ResolvedFindings int64 `json:"resolved_findings"`
	RunResults       int64 `json:"run_results"`
	KeyAliases       int64 `json:"key_aliases"`
	Reports          int64 `json:"raw_reports"`
	AbandonedUploads int64 `json:"abandoned_uploads"`
	// SBOMs past retention (docs/54 W4, D159), and the component rows that went with them.
	SBOMs          int64 `json:"sboms"`
	SBOMComponents int64 `json:"sbom_components"`
}

func (r TenantResult) total() int64 {
	return r.Occurrences + r.ResolvedFindings + r.RunResults + r.KeyAliases + r.Reports + r.AbandonedUploads + r.SBOMs
}

// reportsPerPass bounds the object deletions of one tenant in one sweep; the rest wait for the next.
const reportsPerPass = 1000

// sweepTenant removes one tenant's expired data. Each step runs independently so a persistent failure
// in one category (or one undeletable object) cannot block purging later categories such as raw reports.
func (s *Sweeper) sweepTenant(ctx context.Context, tenantID uuid.UUID, p domain.RetentionPolicy) (TenantResult, error) {
	var res TenantResult
	var errs []error
	now := s.now()
	if c := domain.Cutoff(now, p.OccurrencesDays); !c.IsZero() {
		if n, err := s.store.PurgeAbsentOccurrences(ctx, tenantID, c); err != nil {
			errs = append(errs, fmt.Errorf("purging absent occurrences: %w", err))
		} else {
			res.Occurrences = n
		}
		if n, err := s.store.PurgeKeyAliases(ctx, tenantID, c); err != nil {
			errs = append(errs, fmt.Errorf("purging key aliases: %w", err))
		} else {
			res.KeyAliases = n
		}
	}
	if c := domain.Cutoff(now, p.ResolvedFindingsDays); !c.IsZero() {
		if n, err := s.store.PurgeResolvedFindings(ctx, tenantID, c); err != nil {
			errs = append(errs, fmt.Errorf("purging resolved findings: %w", err))
		} else {
			res.ResolvedFindings = n
		}
	}
	if c := domain.Cutoff(now, p.RunResultsDays); !c.IsZero() {
		if n, err := s.store.PurgeRunResults(ctx, tenantID, c); err != nil {
			errs = append(errs, fmt.Errorf("purging run results: %w", err))
		} else {
			res.RunResults = n
		}
	}
	// SBOMs beyond the newest keepPerTrack of their asset and track, or older than maxAgeDays; never the newest.
	if sb := p.SBOMs; sb.KeepPerTrack > 0 || sb.MaxAgeDays > 0 {
		gone, err := s.store.PurgeSBOMs(ctx, tenantID, sb.KeepPerTrack, domain.Cutoff(now, sb.MaxAgeDays))
		res.SBOMs, res.SBOMComponents = gone.SBOMs, gone.Components
		if err != nil {
			errs = append(errs, fmt.Errorf("purging sboms: %w", err))
		}
	}
	if s.objects != nil {
		expired, err := s.store.ExpiredReports(ctx, tenantID, now.Add(-domain.AbandonedUploadAfter),
			domain.Cutoff(now, p.SecretReportsDays), domain.Cutoff(now, p.RawReportsDays), reportsPerPass)
		if err != nil {
			errs = append(errs, fmt.Errorf("listing expired reports: %w", err))
		} else {
			for _, r := range expired {
				if r.Abandoned {
					if claimer, ok := s.store.(interface {
						ClaimAbandonedUpload(ctx context.Context, tenantID, uploadID uuid.UUID) (bool, error)
					}); ok {
						claimed, cerr := claimer.ClaimAbandonedUpload(ctx, tenantID, r.UploadID)
						if cerr != nil {
							s.log.Warn("retention: claiming abandoned upload failed", "tenant", tenantID, "upload", r.UploadID, "error", cerr)
							errs = append(errs, fmt.Errorf("claiming abandoned upload %s: %w", r.UploadID, cerr))
							continue
						}
						if !claimed {
							continue // completed concurrently before purge could claim it (H41)
						}
					}
				}
				shared := false
				if refCheck, ok := s.store.(interface {
					HasOtherLiveUploadForObject(ctx context.Context, tenantID, excludeUploadID uuid.UUID, objectRef string) (bool, error)
				}); ok {
					var serr error
					shared, serr = refCheck.HasOtherLiveUploadForObject(ctx, tenantID, r.UploadID, r.ObjectRef)
					if serr != nil {
						s.log.Warn("retention: checking shared object reference failed", "tenant", tenantID, "upload", r.UploadID, "error", serr)
						errs = append(errs, fmt.Errorf("checking shared object for upload %s: %w", r.UploadID, serr))
						continue
					}
				}
				// The object first, then the row: if the row update fails, the next sweep deletes again (a missing
				// object is not an error), so a report can never be marked gone while it is still stored.
				// Skip deleting the backing object if another non-purged upload still references it (H52).
				if !shared {
					if err := s.objects.Delete(ctx, r.ObjectRef); err != nil {
						s.log.Warn("retention: deleting expired object failed", "tenant", tenantID, "upload", r.UploadID, "error", err)
						errs = append(errs, fmt.Errorf("deleting object for upload %s: %w", r.UploadID, err))
						continue
					}
				}
				if err := s.store.MarkReportPurged(ctx, tenantID, r.UploadID, now); err != nil {
					s.log.Warn("retention: marking report purged failed", "tenant", tenantID, "upload", r.UploadID, "error", err)
					errs = append(errs, fmt.Errorf("marking upload %s purged: %w", r.UploadID, err))
					continue
				}
				if r.Abandoned {
					res.AbandonedUploads++
				} else {
					res.Reports++
				}
			}
		}
	}
	return res, errors.Join(errs...)
}

// SweepTenant removes one tenant's expired data and, when anything went, records it in that tenant's audit log.
func (s *Sweeper) SweepTenant(ctx context.Context, tenantID uuid.UUID) (TenantResult, error) {
	if s.off {
		return TenantResult{}, nil
	}
	// Read for every sweep. When it cannot be read nothing is deleted: the tenant may have asked for a longer period.
	stored, err := s.store.ListPoliciesByKind(ctx, tenantID, domain.RetentionPolicyKind)
	if err != nil {
		return TenantResult{}, fmt.Errorf("reading the retention policies: %w", err)
	}
	inForce, err := domain.ResolveRetention(s.policy, stored)
	if err != nil {
		return TenantResult{}, err
	}
	res, sweepErr := s.sweepTenant(ctx, tenantID, inForce.Policy)
	var auditErr error
	if res.total() > 0 {
		auditErr = s.audit(ctx, tenantID, res, inForce)
	}
	return res, errors.Join(sweepErr, auditErr)
}

// Sweep maintains the logs (when it has the owner role) and then every tenant. One tenant's failure is logged
// and does not stop the others.
func (s *Sweeper) Sweep(ctx context.Context) {
	if s.owner != nil {
		if err := MaintainLogs(ctx, s.owner, s.policy, !s.off, s.now(), s.log); err != nil {
			s.log.Warn("retention: maintaining the event and audit partitions failed", "error", err)
			schedule.Fail(ctx, err)
		}
	}
	tenants, err := s.tenants(ctx)
	if err != nil {
		s.log.Warn("retention: listing tenants failed", "error", err)
		schedule.Fail(ctx, err)
		return
	}
	for _, t := range tenants {
		res, err := s.SweepTenant(ctx, t)
		if res.total() > 0 {
			s.log.Info("retention removed expired data", "tenant", t, "occurrences", res.Occurrences,
				"resolved_findings", res.ResolvedFindings, "run_results", res.RunResults, "key_aliases", res.KeyAliases,
				"raw_reports", res.Reports, "abandoned_uploads", res.AbandonedUploads, "sboms", res.SBOMs, "sbom_components", res.SBOMComponents)
		}
		if err != nil {
			s.log.Warn("retention failed for a tenant", "tenant", t, "error", err)
			schedule.FailFor(ctx, t, err)
		}
	}
}

// audit records a deletion as evidence: what kind, how many, and the policy that decided it.
func (s *Sweeper) audit(ctx context.Context, tenantID uuid.UUID, res TenantResult, by domain.RetentionInForce) error {
	err := s.store.RecordAudit(ctx, auth.AuditEvent{
		TenantID: tenantID, Actor: "system:retention", Action: "retention.purge", ResourceType: "tenant", ResourceID: tenantID.String(),
		Detail: map[string]any{"removed": res, "policy": by.Policy, "resources": by.Resources},
	})
	if err != nil {
		s.log.Warn("retention: recording the audit entry failed", "tenant", tenantID, "error", err)
		return fmt.Errorf("recording retention audit entry: %w", err)
	}
	return nil
}

// MaintainLogs creates the event and audit partitions of the coming months and, with drop, drops the months past retention:
// the configuration's, or what a ClusterRetentionPolicy says of them (D244). It needs the owner role.
func MaintainLogs(ctx context.Context, owner *pgxpool.Pool, policy domain.RetentionPolicy, drop bool, now time.Time, log *slog.Logger) error {
	if err := store.MaintainPartitions(ctx, owner, now); err != nil {
		return err
	}
	if !drop {
		return nil
	}
	stored, err := store.ClusterPolicies(ctx, owner, domain.RetentionPolicyKind)
	if err != nil {
		return fmt.Errorf("reading the cluster retention policies; no month was dropped: %w", err)
	}
	inForce, err := domain.ResolveRetention(policy, stored)
	if err != nil {
		return fmt.Errorf("no month was dropped: %w", err)
	}
	policy = inForce.Policy
	dropped, err := store.DropExpiredPartitions(ctx, owner, domain.Cutoff(now, policy.EventsDays), domain.Cutoff(now, policy.AuditDays))
	if len(dropped.Partitions) > 0 || dropped.DefaultRows > 0 {
		log.Info("retention dropped expired log months", "partitions", dropped.Partitions, "default_rows", dropped.DefaultRows)
	}
	return err
}

// Run sweeps now and then every interval. Only one replica sweeps at a time: lockPool (rampart_system) holds a
// session advisory lock for the length of a sweep.
func Run(ctx context.Context, s *Sweeper, lockPool *pgxpool.Pool, interval time.Duration) {
	t := schedule.Task{ID: schedule.Retention, Lock: 0x52414d50_52455445, Every: interval, Pool: lockPool, Log: s.log} // "RAMPRETE"
	t.Loop(ctx, func(ctx context.Context) {
		if lockPool != nil {
			// Bookkeeping rows nothing else removes (docs/23 R1, D99), as rampart_system.
			if res, err := store.Housekeeping(ctx, lockPool, s.now()); err != nil {
				s.log.Warn("housekeeping failed", "error", err)
				schedule.Fail(ctx, err)
			} else if len(res) > 0 {
				s.log.Info("housekeeping removed spent rows", "rows", res)
			}
		}
		s.Sweep(ctx)
	})
}
