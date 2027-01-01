package risk

import "rampart/internal/domain"

// PostureWeights are the points that one open finding of each band takes off, shared among the assets. The report prints them, with the
// limits below (D284).
var PostureWeights = map[string]int{"critical": 250, "high": 100, "medium": 30, "low": 5}

// The most that each part can take off, and what one application without a scan does.
const (
	MaxOpenLoss       = 750
	MaxDeadlineLoss   = 150
	MaxNotScannedLoss = 100
	NotScannedLoss    = 20
)

// CalculatePostureScore is the 0-1000 posture score (higher is better) of docs/06 section 2: what is left of 1000 points
// after those PostureLoss takes off.
func CalculatePostureScore(open map[string]int, assetCount int, slaAdherence *float64, coverageGaps int) int {
	l := PostureLoss(open, assetCount, slaAdherence, coverageGaps)
	return 1000 - l.OpenFindings - l.Deadlines - l.NotScanned
}

// PostureLoss says what takes points off the posture score: at most 750 for the open findings, 150 for the deadlines and
// 100 for the applications that were not scanned, so 1000 in all. With nothing open nothing is taken off.
func PostureLoss(open map[string]int, assetCount int, slaAdherence *float64, coverageGaps int) domain.PostureLoss {
	if open["critical"]+open["high"]+open["medium"]+open["low"] == 0 {
		return domain.PostureLoss{}
	}
	weighted := 0
	for band, points := range PostureWeights {
		weighted += open[band] * points
	}
	l := domain.PostureLoss{OpenFindings: min(MaxOpenLoss, weighted/max(1, assetCount)), NotScanned: min(MaxNotScannedLoss, coverageGaps*NotScannedLoss)}
	if slaAdherence != nil && *slaAdherence < 1 {
		l.Deadlines = int((1 - *slaAdherence) * MaxDeadlineLoss)
	}
	return l
}
