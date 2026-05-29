package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"

	qt "github.com/frankban/quicktest"

	"encore.dev/appruntime/exported/config"
	"encore.dev/appruntime/infrasdk/secrets/provider"
)

type fakeProvider struct {
	calls atomic.Int32
	value string
	err   error
}

func (f *fakeProvider) Load(_ context.Context, _ provider.Ref) (string, error) {
	f.calls.Add(1)
	if f.err != nil {
		return "", f.err
	}
	return f.value, nil
}

func newTestManager(t *testing.T, secrets map[string]string, refs map[string]refWithProvider, providers map[string]provider.Provider) *Manager {
	t.Helper()
	return &Manager{
		cfg:       &config.Runtime{EnvCloud: "local"},
		secrets:   secrets,
		providers: providers,
		refs:      refs,
	}
}

func TestLoad_EnvMapTakesPrecedence(t *testing.T) {
	c := qt.New(t)
	fp := &fakeProvider{value: "from-provider"}
	m := newTestManager(t,
		map[string]string{"KEY": "from-env"},
		map[string]refWithProvider{"KEY": {providerName: "p", ID: "x"}},
		map[string]provider.Provider{"p": fp},
	)
	c.Assert(m.Load("KEY", ""), qt.Equals, "from-env")
	c.Assert(fp.calls.Load(), qt.Equals, int32(0))
}

func TestLoad_FallsBackToProvider(t *testing.T) {
	c := qt.New(t)
	fp := &fakeProvider{value: "secret-value"}
	m := newTestManager(t,
		map[string]string{},
		map[string]refWithProvider{"KEY": {providerName: "p", ID: "x"}},
		map[string]provider.Provider{"p": fp},
	)
	c.Assert(m.Load("KEY", ""), qt.Equals, "secret-value")
	c.Assert(fp.calls.Load(), qt.Equals, int32(1))
}

func TestLoad_ProviderResultIsCached(t *testing.T) {
	c := qt.New(t)
	fp := &fakeProvider{value: "secret-value"}
	m := newTestManager(t,
		nil,
		map[string]refWithProvider{"KEY": {providerName: "p", ID: "x"}},
		map[string]provider.Provider{"p": fp},
	)
	c.Assert(m.Load("KEY", ""), qt.Equals, "secret-value")
	c.Assert(m.Load("KEY", ""), qt.Equals, "secret-value")
	c.Assert(m.Load("KEY", ""), qt.Equals, "secret-value")
	c.Assert(fp.calls.Load(), qt.Equals, int32(1))
}

func TestLoad_MissingInLocalReturnsEmpty(t *testing.T) {
	c := qt.New(t)
	m := newTestManager(t, nil, nil, nil)
	c.Assert(m.Load("UNKNOWN", ""), qt.Equals, "")
}

func TestLoad_ProviderErrorInLocalReturnsEmpty(t *testing.T) {
	c := qt.New(t)
	fp := &fakeProvider{err: errors.New("boom")}
	m := newTestManager(t,
		nil,
		map[string]refWithProvider{"KEY": {providerName: "p", ID: "x"}},
		map[string]provider.Provider{"p": fp},
	)
	c.Assert(m.Load("KEY", ""), qt.Equals, "")
}

func TestParseProviders_Empty(t *testing.T) {
	c := qt.New(t)
	providers, refs := parseProviders("")
	c.Assert(providers, qt.IsNil)
	c.Assert(refs, qt.IsNil)
}

func TestParseProviders_RegistersTypes(t *testing.T) {
	c := qt.New(t)

	const typeName = "test_provider_parse"
	provider.Register(typeName, func(raw json.RawMessage) (provider.Provider, error) {
		return &fakeProvider{value: "ok"}, nil
	})

	cfg := `{
		"providers": {"p": {"type": "test_provider_parse"}},
		"refs": {"KEY": {"provider": "p", "id": "abc"}}
	}`
	providers, refs := parseProviders(cfg)
	c.Assert(providers, qt.HasLen, 1)
	c.Assert(refs["KEY"].providerName, qt.Equals, "p")
	c.Assert(refs["KEY"].ID, qt.Equals, "abc")
}
