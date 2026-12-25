package risk

import "rampart/internal/domain"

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
	// Weighted open risk points, per asset: critical 250, high 100, medium 30, low 5.
	weighted := open["critical"]*250 + open["high"]*100 + open["medium"]*30 + open["low"]*5
	l := domain.PostureLoss{OpenFindings: min(750, weighted/max(1, assetCount)), NotScanned: min(100, coverageGaps*20)}
	if slaAdherence != nil && *slaAdherence < 1 {
		l.Deadlines = int((1 - *slaAdherence) * 150)
	}
	return l
}
