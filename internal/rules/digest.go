package rules

// Digest is one notification: the messages to send, more than one when its list is long, and
// the alerts they stand for.
type Digest struct {
	Group   string   // the digest it belongs to: a device and rule, or a device and incident
	Parts   []Alert  // the messages, in the order to send them
	Rows    []int64  // the alerts in it, see Alert.StoreID
	Alerts  int      // how many alerts, recoveries included
	Hits    int      // how many log lines set them off
	Targets []string // what they are about: ports, neighbours and so on
}

// Single is the notification of one alert as it is.
func Single(a Alert) Digest {
	d := Digest{Parts: []Alert{a}, Alerts: 1, Hits: max(1, a.Count), Targets: []string{a.Key}}
	if a.StoreID > 0 {
		d.Rows = []int64{a.StoreID}
	}
	return d
}
