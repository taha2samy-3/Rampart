package domain

import (
	"slices"
	"testing"
	"time"
)

var readAt = time.Date(2027, 1, 4, 8, 0, 0, 0, time.UTC)

func earlier(d time.Duration) *time.Time {
	t := readAt.Add(-d)
	return &t
}

// The table of docs/58 section 3, and what goes with it.
func TestWhatAReadingMeans(t *testing.T) {
	open := []TicketFinding{{State: StateOpen}}
	fixed := []TicketFinding{{State: StateFixed}}
	done := func(reason string) TicketSeen { return TicketSeen{Phase: SeenDone, Reason: reason, ClosedBy: "Robin"} }
	doing := TicketSeen{Phase: SeenDoing}
	gone := TicketSeen{Missing: true}
	for name, c := range map[string]struct {
		was      TicketReading
		seen     TicketSeen
		state    string
		answer   string
		sentBack int
		doneAt   *time.Time
		held     bool
		saw      []string
	}{
		"open on both sides":                      {was: TicketReading{State: TicketOpen}, seen: doing, state: TicketOpen},
		"closed on both sides":                    {was: TicketReading{State: TicketClosed}, seen: done(DoneFixed), state: TicketClosed},
		"a person closed it as fixed":             {was: TicketReading{State: TicketOpen}, seen: done(DoneFixed), state: TicketOpen, answer: AnswerWaiting, doneAt: &readAt, saw: []string{SawClosed}},
		"as a duplicate":                          {was: TicketReading{State: TicketOpen}, seen: done(DoneDuplicate), state: TicketOpen, answer: AnswerWaiting, doneAt: &readAt, saw: []string{SawClosed}},
		"as won't do":                             {was: TicketReading{State: TicketOpen}, seen: done(DoneWontDo), state: TicketOpen, doneAt: &readAt, saw: []string{SawClosed}},
		"as a false positive":                     {was: TicketReading{State: TicketOpen}, seen: done(DoneFalsePositive), state: TicketOpen, doneAt: &readAt, saw: []string{SawClosed}},
		"as not affected":                         {was: TicketReading{State: TicketOpen}, seen: done(DoneNotAffected), state: TicketOpen, doneAt: &readAt, saw: []string{SawClosed}},
		"still closed, already answered":          {was: TicketReading{State: TicketOpen, DoneAt: earlier(time.Hour), Reason: DoneWontDo, Answer: AnswerRequested}, seen: done(DoneWontDo), state: TicketOpen, answer: AnswerRequested, doneAt: earlier(time.Hour)},
		"another reason was given later":          {was: TicketReading{State: TicketOpen, DoneAt: earlier(time.Hour), Reason: DoneFixed, Answer: AnswerWaiting}, seen: done(DoneWontDo), state: TicketOpen, doneAt: &readAt},
		"the person opened it again":              {was: TicketReading{State: TicketOpen, DoneAt: earlier(time.Hour), Answer: AnswerStopped, SentBack: 2}, seen: doing, state: TicketOpen, saw: []string{SawReopened}},
		"Rampart opened it again":                 {was: TicketReading{State: TicketOpen, SentBack: 1}, seen: doing, state: TicketOpen, sentBack: 1},
		"closed again after that":                 {was: TicketReading{State: TicketOpen, SentBack: 1}, seen: done(DoneFixed), state: TicketOpen, answer: AnswerWaiting, sentBack: 1, doneAt: &readAt, saw: []string{SawClosed}},
		"closed there and not needed":             {was: TicketReading{State: TicketOpen, Off: true}, seen: done(DoneFixed), state: TicketClosed, saw: []string{SawClosed}},
		"open there and to be closed":             {was: TicketReading{State: TicketOpen, Off: true}, seen: doing, state: TicketOpen},
		"open there again and to be reopened":     {was: TicketReading{State: TicketClosed, Off: true, Answer: AnswerBack, SentBack: 1}, seen: doing, state: TicketOpen, saw: []string{SawReopened}},
		"to be reopened and still closed":         {was: TicketReading{State: TicketClosed, Off: true, Answer: AnswerBack, SentBack: 1}, seen: done(DoneFixed), state: TicketClosed, answer: AnswerBack, sentBack: 1},
		"reopened although the finding is closed": {was: TicketReading{State: TicketClosed}, seen: doing, state: TicketClosed, answer: AnswerLeft, saw: []string{SawLeft}},
		"and that is told once":                   {was: TicketReading{State: TicketClosed, Answer: AnswerLeft}, seen: doing, state: TicketClosed, answer: AnswerLeft},
		"and closed again":                        {was: TicketReading{State: TicketClosed, Answer: AnswerLeft}, seen: done(DoneOther), state: TicketClosed},
		"held and already closed there":           {was: TicketReading{State: TicketOpen, Off: true, Held: true}, seen: done(DoneFixed), state: TicketClosed, saw: []string{SawClosed}},
		"held and open there":                     {was: TicketReading{State: TicketOpen, Off: true, Held: true}, seen: doing, state: TicketOpen, held: true},
		"held and closed by a person":             {was: TicketReading{State: TicketOpen, Held: true}, seen: done(DoneWontDo), state: TicketOpen, held: true},
		"not there, for the first time":           {was: TicketReading{State: TicketOpen}, seen: gone, state: TicketOpen},
		"not there, a moment later":               {was: TicketReading{State: TicketOpen, MissingAt: earlier(20 * time.Minute)}, seen: gone, state: TicketOpen},
		"not there, an hour later":                {was: TicketReading{State: TicketOpen, MissingAt: earlier(time.Hour), Answer: AnswerWaiting, DoneAt: earlier(time.Hour)}, seen: gone, state: TicketMissing, saw: []string{SawMissing}},
		"it stays away":                           {was: TicketReading{State: TicketMissing}, seen: gone, state: TicketMissing},
		"it is there again, open":                 {was: TicketReading{State: TicketMissing, Findings: open}, seen: doing, state: TicketOpen, saw: []string{SawFound}},
		"again, closed, with an open finding":     {was: TicketReading{State: TicketMissing, Findings: open}, seen: done(DoneFixed), state: TicketOpen, answer: AnswerWaiting, doneAt: &readAt, saw: []string{SawFound, SawClosed}},
		"again, closed, with a closed finding":    {was: TicketReading{State: TicketMissing, Findings: fixed}, seen: done(DoneFixed), state: TicketClosed, saw: []string{SawFound, SawClosed}},
		"again, open, with a closed finding":      {was: TicketReading{State: TicketMissing, Findings: fixed}, seen: doing, state: TicketOpen, saw: []string{SawFound}},
	} {
		t.Run(name, func(t *testing.T) {
			got, saw := c.was.See(c.seen, readAt)
			if got.State != c.state || got.Answer != c.answer || got.SentBack != c.sentBack || got.Held != c.held || !slices.Equal(saw, c.saw) {
				t.Errorf("state %s answer %q sent back %d held %v saw %v", got.State, got.Answer, got.SentBack, got.Held, saw)
			}
			if (got.DoneAt == nil) != (c.doneAt == nil) || got.DoneAt != nil && !got.DoneAt.Equal(*c.doneAt) {
				t.Errorf("closed since %v, want %v", got.DoneAt, c.doneAt)
			}
			if !c.seen.Missing && got.Phase != c.seen.Phase {
				t.Errorf("seen as %q", got.Phase)
			}
			if again, saw := got.See(c.seen, readAt); again.State != got.State || again.Answer != got.Answer || len(saw) != 0 {
				t.Errorf("read twice it changes: %+v %v", again, saw)
			}
		})
	}
}

// An old ticket that changed just now is read again tomorrow, and not in a hundred years.
// The page says since when a ticket is gone.
func TestAMissingTicketKeepsWhenItWent(t *testing.T) {
	first := readAt.Add(-2 * time.Hour)
	n, saw := TicketReading{State: TicketOpen, MissingAt: &first}.See(TicketSeen{Missing: true}, readAt)
	if n.State != TicketMissing || n.MissingAt == nil || !n.MissingAt.Equal(first) || len(saw) != 1 {
		t.Fatalf("%+v %v", n, saw)
	}
}

func TestAChangeKeepsATicketInTheReadings(t *testing.T) {
	old := readAt.AddDate(-1, 0, 0)
	for name, c := range map[string]struct {
		was  TicketReading
		seen TicketSeen
	}{
		"closed there": {TicketReading{State: TicketOpen, Off: true}, TicketSeen{Phase: SeenDone}},
		"opened there": {TicketReading{State: TicketClosed, Phase: SeenDone}, TicketSeen{Phase: SeenDoing}},
		"not there":    {TicketReading{State: TicketClosed, Phase: SeenDone}, TicketSeen{Missing: true}},
	} {
		c.was.Updated = old
		got, _ := c.was.See(c.seen, readAt)
		if next := got.NextRead(1, readAt); !got.Updated.Equal(readAt) || next.After(readAt.Add(ReadClosedEvery)) {
			t.Errorf("%s: changed %v, read again %v", name, got.Updated, next)
		}
	}
	was := TicketReading{State: TicketClosed, Phase: SeenDone, Updated: old}
	if got, _ := was.See(TicketSeen{Phase: SeenDone, Assignee: "Sam"}, readAt); !got.Updated.Equal(old) {
		t.Error("a ticket on which nothing happened counts as changed")
	}
}

func TestAReadingKeepsWhatThePlatformTells(t *testing.T) {
	was := TicketReading{State: TicketOpen, Ref: "SEC-1", URL: "https://t.example/SEC-1", PlatformID: "10", Reason: DoneFixed, ClosedBy: "Robin", MissingAt: earlier(time.Minute)}
	n, _ := was.See(TicketSeen{Phase: SeenDoing, Status: "In review", Assignee: "Sam", Reason: DoneFixed, ClosedBy: "Robin", NewRef: "PAY-7", URL: "https://t.example/PAY-7", PlatformID: "10"}, readAt)
	if n.Ref != "PAY-7" || n.URL != "https://t.example/PAY-7" || n.Status != "In review" || n.Assignee != "Sam" || n.MissingAt != nil {
		t.Errorf("%+v", n)
	}
	if n.Reason != "" || n.ClosedBy != "" {
		t.Errorf("an open ticket is done because of %q by %q", n.Reason, n.ClosedBy)
	}
	n, _ = n.See(TicketSeen{Phase: SeenTodo}, readAt)
	if n.Ref != "PAY-7" || n.URL != "https://t.example/PAY-7" || n.PlatformID != "10" || n.Assignee != "" {
		t.Errorf("what the platform did not say: %+v", n)
	}
}

func TestWhenATicketIsReadAgain(t *testing.T) {
	for name, c := range map[string]struct {
		r    TicketReading
		open int
		want time.Duration
	}{
		"open":                     {TicketReading{State: TicketOpen}, 40, 15 * time.Minute},
		"one of very many":         {TicketReading{State: TicketOpen}, 7200, 4 * time.Hour},
		"closed":                   {TicketReading{State: TicketClosed, Updated: readAt.AddDate(0, 0, -89)}, 7200, 24 * time.Hour},
		"missing":                  {TicketReading{State: TicketMissing, Updated: readAt.AddDate(0, 0, -29)}, 1, 24 * time.Hour},
		"not found once":           {TicketReading{State: TicketOpen, MissingAt: earlier(20 * time.Minute)}, 1, 40 * time.Minute},
		"closed for a long time":   {TicketReading{State: TicketClosed, Updated: readAt.AddDate(0, 0, -91)}, 1, readAt.AddDate(100, 0, 0).Sub(readAt)},
		"missing for a long time":  {TicketReading{State: TicketMissing, Updated: readAt.AddDate(0, 0, -31)}, 1, readAt.AddDate(100, 0, 0).Sub(readAt)},
		"open and quiet for years": {TicketReading{State: TicketOpen, Updated: readAt.AddDate(-3, 0, 0)}, 1, 15 * time.Minute},
	} {
		if got := c.r.NextRead(c.open, readAt).Sub(readAt); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}
