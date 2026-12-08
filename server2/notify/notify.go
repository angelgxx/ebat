package notify

type Event struct {
	Type    string
	AgentID string
	IP      string
	Info    map[string]interface{}
	Output  string
}

var events = make(chan Event, 128)

func Subscribe() <-chan Event { return events }

func NewAgent(agentID, ip string, info map[string]interface{}) {
	e := Event{Type: "new_agent", AgentID: agentID, IP: ip, Info: info}
	select {
	case events <- e:
	default:
	}
}

func Result(agentID, output string) {
	e := Event{Type: "result", AgentID: agentID, Output: output}
	select {
	case events <- e:
	default:
	}
}
