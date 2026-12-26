package limiter

import (
	"sync"
	"testing"

	"github.com/OpenWayz/XrayR/api"
)

func TestAcquireUserConn_LimitAndRelease(t *testing.T) {
	l := New()
	tag := "node_1"
	users := []api.UserInfo{
		{UID: 1, Email: "u1@test.com", ConnectLimit: 2},
		{UID: 2, Email: "u2@test.com", ConnectLimit: 0},
	}
	if err := l.AddInboundLimiter(tag, 0, &users, nil); err != nil {
		t.Fatalf("AddInboundLimiter failed: %v", err)
	}

	u1Key := "node_1|u1@test.com|1"
	u2Key := "node_1|u2@test.com|2"

	rel1, reject := l.AcquireUserConn(tag, u1Key)
	if reject || rel1 == nil {
		t.Fatalf("expected 1st connection to be allowed")
	}
	rel2, reject := l.AcquireUserConn(tag, u1Key)
	if reject || rel2 == nil {
		t.Fatalf("expected 2nd connection to be allowed")
	}
	rel3, reject := l.AcquireUserConn(tag, u1Key)
	if !reject || rel3 != nil {
		t.Fatalf("expected 3rd connection to be rejected")
	}

	// Releasing twice must only decrement once.
	rel1()
	rel1()

	rel4, reject := l.AcquireUserConn(tag, u1Key)
	if reject || rel4 == nil {
		t.Fatalf("expected connection after release to be allowed")
	}
	_, reject = l.AcquireUserConn(tag, u1Key)
	if !reject {
		t.Fatalf("expected connection to be rejected when limit reached again")
	}

	rel2()
	rel4()

	// ConnectLimit == 0 means unlimited.
	for i := 0; i < 10; i++ {
		rel, reject := l.AcquireUserConn(tag, u2Key)
		if reject || rel != nil {
			t.Fatalf("expected unlimited user connection %d to be allowed without tracking", i)
		}
	}
}

func TestAcquireUserConn_Concurrent(t *testing.T) {
	l := New()
	tag := "node_concurrent"
	users := []api.UserInfo{
		{UID: 1, Email: "u1@test.com", ConnectLimit: 50},
	}
	if err := l.AddInboundLimiter(tag, 0, &users, nil); err != nil {
		t.Fatalf("AddInboundLimiter failed: %v", err)
	}

	u1Key := "node_concurrent|u1@test.com|1"
	var wg sync.WaitGroup
	var mu sync.Mutex
	var releases []func()

	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, reject := l.AcquireUserConn(tag, u1Key)
			if !reject && rel != nil {
				mu.Lock()
				releases = append(releases, rel)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if len(releases) != 50 {
		t.Fatalf("expected exactly 50 allowed connections, got %d", len(releases))
	}
	for _, rel := range releases {
		rel()
	}

	rel, reject := l.AcquireUserConn(tag, u1Key)
	if reject || rel == nil {
		t.Fatalf("expected connection to be allowed after all released")
	}
	rel()
}
