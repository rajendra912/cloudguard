package ai

import (
	"context"
	"sync"
	"time"

	"github.com/rajendra912/cloudguard/internal/models"
)

// MockAnalyzer is a thread-safe deterministic Analyzer implementation for offline unit tests.
// It supports fixed responses, custom callbacks, scripted error sequences (e.g., 429/503/401),
// raw JSON parsing tests, artificial latency for timeout tests, and concurrency instrumentation.
type MockAnalyzer struct {
	mu            sync.Mutex
	Response      *AnalysisResponse
	RawJSON       string
	Errors        []error
	Err           error
	Delay         time.Duration
	Fn            func(ctx context.Context, req AnalysisRequest) (*AnalysisResponse, error)
	calls         []AnalysisRequest
	attemptIndex  int
	inFlight      int
	maxConcurrent int
}

// Analyze records the request, tracks peak concurrency, honors context deadlines during Delay,
// and executes scripted error/response behavior.
func (m *MockAnalyzer) Analyze(ctx context.Context, req AnalysisRequest) (*AnalysisResponse, error) {
	m.mu.Lock()
	m.calls = append(m.calls, req)
	idx := m.attemptIndex
	m.attemptIndex++
	m.inFlight++
	if m.inFlight > m.maxConcurrent {
		m.maxConcurrent = m.inFlight
	}
	delay := m.Delay
	fn := m.Fn
	var scriptedErr error
	if idx < len(m.Errors) {
		scriptedErr = m.Errors[idx]
	} else {
		scriptedErr = m.Err
	}
	rawJSON := m.RawJSON
	resp := m.Response
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.inFlight--
		m.mu.Unlock()
	}()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if fn != nil {
		return fn(ctx, req)
	}
	if scriptedErr != nil {
		return nil, scriptedErr
	}
	if rawJSON != "" {
		return ParseAnalysisResponse(rawJSON)
	}
	if resp != nil {
		return cloneAnalysisResponse(resp), nil
	}
	return &AnalysisResponse{
		Enrichments:   []FindingEnrichment{},
		ExtraFindings: []models.Finding{},
	}, nil
}

// Calls returns a defensive copy of all recorded AnalysisRequests.
func (m *MockAnalyzer) Calls() []AnalysisRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]AnalysisRequest, len(m.calls))
	copy(out, m.calls)
	return out
}

// CallCount returns the total number of Analyze invocations.
func (m *MockAnalyzer) CallCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.calls)
}

// MaxConcurrent returns the peak number of simultaneous in-flight Analyze calls observed.
func (m *MockAnalyzer) MaxConcurrent() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.maxConcurrent
}

func cloneAnalysisResponse(in *AnalysisResponse) *AnalysisResponse {
	out := &AnalysisResponse{
		Enrichments:   make([]FindingEnrichment, len(in.Enrichments)),
		ExtraFindings: make([]models.Finding, len(in.ExtraFindings)),
		Provider:      in.Provider,
	}
	for i, e := range in.Enrichments {
		cp := e
		if e.Patch != nil {
			p := *e.Patch
			cp.Patch = &p
		}
		out.Enrichments[i] = cp
	}
	for i, f := range in.ExtraFindings {
		cp := f
		if f.Patch != nil {
			p := *f.Patch
			cp.Patch = &p
		}
		out.ExtraFindings[i] = cp
	}
	return out
}
