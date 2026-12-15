package webdetector

import "time"

// The open arm on the challenge vhost list (2026-12-15). The vhost list's
// score / uniq_ip / rps are the scorer's reading at the row's last
// transition, and an adopted arm (P5b, auto_rehydrated) has none: after every
// restart each live automatic arm read score=0 uniq_ip=0 rps=0 (the fleet,
// 2026-12-15 01:48, a deploy), and the list never said WHICH trigger armed it
// (rung_trigger is what put the vhost at v2, suspicious_vhost for every
// automatic arm). The arm ledger holds both, and keeps them across a restart
// (the vhost_arms.json snapshot), so the row carries the ledger's own record
// of the arm: what armed it and with what, and its counts so far. cfm-web's
// "Currently challenged" reads it.
//
// Only the host's OWN arm (ownArm's rule: a www. row never shows its apex's),
// and only for an admin caller: the arm's evidence is the detection's own
// reading, operator policy like the arm ledger's shadow (endpoint scope
// inventory). Absent = the ledger holds no arm for the host: a manual or
// attack arm, an automatic arm this process booked auto_lost, or the ledger
// cap. After an adoption the counts cover only what followed it
// (rehydrated > 0); trigger, on, score and uniq_ip are the arm's own.

// ChallengeVhostArm is a host's open automatic arm as the arm ledger books it.
type ChallengeVhostArm struct {
	// Trigger: score_on | uniqip_on | uniqip_max ("" on a record without one).
	Trigger string    `json:"trigger"`
	On      time.Time `json:"on"`
	// Score / UniqIP: the scorer's reading when the arm opened.
	Score  float64 `json:"score"`
	UniqIP int     `json:"uniq_ip"`
	// Streak: re-arms in a row (each within the re-arm window of the last
	// lift); Rehydrated: adoptions since it opened (P5b).
	Streak     int `json:"streak"`
	Rehydrated int `json:"rehydrated,omitempty"`
	// The counts so far, the arm_outcome row's (vhost_arm_sofar.go):
	// clients, except rejects / asks / clicks (events).
	Challenged       int  `json:"challenged"`
	ChallengedCapped bool `json:"challenged_capped,omitempty"`
	ChallengedBot    int  `json:"challenged_bot"`
	Solved           int  `json:"solved"`
	Rejects          int  `json:"rejects"`
	RejectedClients  int  `json:"rejected_clients"`
	RejectedUnsolved int  `json:"rejected_unsolved"`
	Asks             int  `json:"asks"`
	AskedClients     int  `json:"asked_clients"`
	Clicks           int  `json:"clicks"`
}

// ownArmView reads host's own open arm (nil with none).
func (l *armLedger) ownArmView(host string) *ChallengeVhostArm {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.open[host]
	if a == nil {
		return nil
	}
	browser, solved := armBrowserSolved(a)
	return &ChallengeVhostArm{
		Trigger: a.trigger, On: a.on, Score: a.score, UniqIP: a.uniq,
		Streak: a.streak, Rehydrated: a.rehydrated,
		Challenged: len(a.chal), ChallengedCapped: a.chalCapped,
		ChallengedBot: len(a.chal) - browser, Solved: solved,
		Rejects: a.rejects, RejectedClients: len(a.rejected), RejectedUnsolved: armRejectedUnsolved(a),
		Asks: a.asks, AskedClients: len(a.asked), Clicks: a.clicks,
	}
}

// withArmTrigger adds the trigger of host's own open arm to an auto_off
// row's payload (2026-12-15): the lift names what it ends, so a reader of
// the history alone (cfm-web) need not find the auto_on. The callers write
// the row BEFORE armClosed, while the ledger still holds the arm; a host the
// ledger never booked (or a payload that already names one) is unchanged.
func withArmTrigger(host string, payload map[string]interface{}) map[string]interface{} {
	if _, ok := payload["trigger"]; ok {
		return payload
	}
	trigger, _, ok := vhostArms.ownArm(host, time.Now())
	if !ok || trigger == "" {
		return payload
	}
	if payload == nil {
		payload = map[string]interface{}{}
	}
	payload["trigger"] = trigger
	return payload
}
