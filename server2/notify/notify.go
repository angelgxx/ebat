package notify

// Event — уведомление для консоли, публикуемое сервером.
type Event struct {
	Type    string // например "new_agent", "result"
	AgentID string
	IP      string
	Info    map[string]interface{}
	Output  string // для события "result" — вывод шелла/команды
}

var events = make(chan Event, 128)

// Subscribe возвращает канал, по которому приходят события консоли.
func Subscribe() <-chan Event { return events }

// NewAgent публикует событие "new_agent".
func NewAgent(agentID, ip string, info map[string]interface{}) {
	e := Event{Type: "new_agent", AgentID: agentID, IP: ip, Info: info}
	select {
	case events <- e:
	default:
	}
}

// Result публикует событие "result" (вывод команды агента).
func Result(agentID, output string) {
	e := Event{Type: "result", AgentID: agentID, Output: output}
	select {
	case events <- e:
	default:
	}
}
