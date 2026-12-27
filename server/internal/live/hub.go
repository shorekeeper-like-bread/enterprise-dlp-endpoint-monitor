package live

import (
	"strings"
	"sync"

	"github.com/google/uuid"
)

// Message là một tin gửi tới dashboard đang mở.
type Message struct {
	Topic string `json:"topic"`
	Type  string `json:"type"`
	Data  any    `json:"data,omitempty"`
}

// Hub nối dữ liệu từ agent tới các dashboard đang xem. Chỉ nằm trong RAM: mất thì dashboard tự tải lại từ DB.
type Hub struct {
	mu     sync.Mutex
	subs   map[string]map[*Subscriber]bool
	agents map[uuid.UUID]chan struct{} // đánh thức stream telemetry khi số người xem đổi
	dirty  map[uuid.UUID]bool          // máy có thay đổi chưa báo cho lưới thiết bị
	closed bool
	policy uint64 // tăng mỗi lần có gói policy mới
}

// Subscriber nhận tin của một dashboard. C đóng nghĩa là dashboard đọc quá chậm hoặc server đang tắt.
type Subscriber struct {
	C      chan Message
	topics map[string]bool
	gone   bool
}

const TopicFleet = "fleet"

func DeviceTopic(id uuid.UUID) string { return "device:" + id.String() }
func LockTopic(id uuid.UUID) string   { return "lock:" + id.String() }

func NewHub() *Hub {
	return &Hub{subs: map[string]map[*Subscriber]bool{}, agents: map[uuid.UUID]chan struct{}{}, dirty: map[uuid.UUID]bool{}}
}

func (h *Hub) Join() *Subscriber {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := &Subscriber{C: make(chan Message, 256), topics: map[string]bool{}}
	if h.closed {
		h.drop(s)
	}
	return s
}

func (h *Hub) Leave(s *Subscriber) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.drop(s)
}

func (h *Hub) Subscribe(s *Subscriber, topic string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s.gone {
		return
	}
	if h.subs[topic] == nil {
		h.subs[topic] = map[*Subscriber]bool{}
	}
	h.subs[topic][s], s.topics[topic] = true, true
	h.wake(topic)
}

func (h *Hub) Unsubscribe(s *Subscriber, topic string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.remove(s, topic)
}

func (h *Hub) Watched(topic string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs[topic]) > 0
}

// WatchedPrefix cho biết có ai theo dõi topic nào bắt đầu bằng prefix không.
func (h *Hub) WatchedPrefix(prefix string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for topic := range h.subs {
		if strings.HasPrefix(topic, prefix) {
			return true
		}
	}
	return false
}

func (h *Hub) Publish(m Message) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs[m.Topic] {
		select {
		case s.C <- m:
		default:
			h.drop(s) // bỏ bớt tin sẽ làm màn hình sai; để dashboard nối lại và tải mới
		}
	}
}

func (h *Hub) DeviceChanged(id uuid.UUID) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dirty[id] = true
}

// TakeChanged trả rồi xóa danh sách máy vừa thay đổi.
func (h *Hub) TakeChanged() []uuid.UUID {
	h.mu.Lock()
	defer h.mu.Unlock()
	ids := make([]uuid.UUID, 0, len(h.dirty))
	for id := range h.dirty {
		ids = append(ids, id)
	}
	clear(h.dirty)
	return ids
}

// Close ngắt mọi dashboard để server tắt được ngay.
func (h *Hub) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	for _, subs := range h.subs {
		for s := range subs {
			h.drop(s)
		}
	}
}

// PolicyChanged báo mọi máy đang nối tải gói policy mới.
func (h *Hub) PolicyChanged() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.policy++
	for _, wake := range h.agents {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

// AgentChanged báo stream của một máy đọc lại điều server muốn máy đó biết.
func (h *Hub) AgentChanged(id uuid.UUID) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.wake(DeviceTopic(id))
}

func (h *Hub) policyEdition() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.policy
}

// agent đăng ký stream telemetry của một máy; máy nối lại thì stream mới thay stream cũ.
func (h *Hub) agent(id uuid.UUID) (wake chan struct{}, done func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	wake = make(chan struct{}, 1)
	h.agents[id] = wake
	return wake, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.agents[id] == wake {
			delete(h.agents, id)
		}
	}
}

func (h *Hub) drop(s *Subscriber) {
	if s.gone {
		return
	}
	s.gone = true
	close(s.C)
	for topic := range s.topics {
		h.remove(s, topic)
	}
}

func (h *Hub) remove(s *Subscriber, topic string) {
	delete(s.topics, topic)
	delete(h.subs[topic], s)
	if len(h.subs[topic]) == 0 {
		delete(h.subs, topic)
	}
	h.wake(topic)
}

func (h *Hub) wake(topic string) {
	const prefix = "device:"
	if len(topic) <= len(prefix) || topic[:len(prefix)] != prefix {
		return
	}
	id, err := uuid.Parse(topic[len(prefix):])
	if err != nil {
		return
	}
	select {
	case h.agents[id] <- struct{}{}:
	default:
	}
}
