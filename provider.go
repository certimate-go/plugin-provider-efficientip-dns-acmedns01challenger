package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/efficientip"
)

const (
	providerType = "efficientip-dns"
	accessType   = "efficientip-dns"
)

type accessConfig struct {
	Username setting `json:"username"`
	Password setting `json:"password"`
	Hostname setting `json:"hostname"`
	DnsName  setting `json:"dnsName"`
}

func (c accessConfig) validate() error {
	if c.Username == "" {
		return fmt.Errorf("DNS access config requires %s", "username")
	}
	if c.Password == "" {
		return fmt.Errorf("DNS access config requires %s", "password")
	}
	if c.Hostname == "" {
		return fmt.Errorf("DNS access config requires %s", "hostname")
	}
	if c.DnsName == "" {
		return fmt.Errorf("DNS access config requires %s", "dnsName")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	InsecureSkipVerify setting `json:"insecureSkipVerify"`
	ViewName           setting `json:"viewName"`
	HttpTimeout        setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	values := map[string]string{
		"EFFICIENTIP_USERNAME":             string(access.Username),
		"EFFICIENTIP_PASSWORD":             string(access.Password),
		"EFFICIENTIP_HOSTNAME":             string(access.Hostname),
		"EFFICIENTIP_DNS_NAME":             string(access.DnsName),
		"EFFICIENTIP_INSECURE_SKIP_VERIFY": string(opts.InsecureSkipVerify),
		"EFFICIENTIP_VIEW_NAME":            string(opts.ViewName),
		"EFFICIENTIP_HTTP_TIMEOUT":         string(opts.HttpTimeout),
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
