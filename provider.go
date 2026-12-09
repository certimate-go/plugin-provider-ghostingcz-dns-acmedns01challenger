package main

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/ghostingcz"
)

const (
	providerType = "ghostingcz-dns"
	accessType   = "ghostingcz-dns"
)

type accessConfig struct {
	Login    setting `json:"login"`
	Password setting `json:"password"`
}

func (c accessConfig) validate() error {
	return nil
}

type providerConfig struct {
	dnsSettings
	HttpTimeout setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	values := map[string]string{
		"GHOSTINGCZ_LOGIN":        string(access.Login),
		"GHOSTINGCZ_PASSWORD":     string(access.Password),
		"GHOSTINGCZ_HTTP_TIMEOUT": string(opts.HttpTimeout),
	}
	if opts.TTL > 0 {
		values["GHOSTINGCZ_TTL"] = strconv.Itoa(opts.TTL)
	}
	restore, err := withEnvironment(values)
	if err != nil {
		return nil, err
	}
	defer restore()
	return upstream.NewDNSProvider()
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}
