package notify

import "sync"

type Event struct {
	Type    string
	AgentID string
	IP      string
	Info    map[string]interface{}
	Output  string
}

var (
	mu   sync.Mutex
	subs = make(map[chan Event]struct{})
)

// Subscribe returns a per-subscriber channel. Multiple consumers (console,
// web API, WebSocket hub) can subscribe without stealing events from each
// other.
func Subscribe() <-chan Event {
	ch := make(chan Event, 128)
	mu.Lock()
	subs[ch] = struct{}{}
	mu.Unlock()
	return ch
}

func Unsubscribe(ch <-chan Event) {
	mu.Lock()
	for sub := range subs {
		if sub == ch {
			delete(subs, sub)
			close(sub)
			break
		}
	}
	mu.Unlock()
}

func publish(e Event) {
	mu.Lock()
	for ch := range subs {
		select {
		case ch <- e:
		default:
			// Slow consumer: do not block C2 request handling.
		}
	}
	mu.Unlock()
}

func NewAgent(agentID, ip string, info map[string]interface{}) {
	publish(Event{Type: "new_agent", AgentID: agentID, IP: ip, Info: info})
}

func Result(agentID, output string) {
	publish(Event{Type: "result", AgentID: agentID, Output: output})
}
