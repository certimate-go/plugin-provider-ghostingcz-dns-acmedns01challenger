package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"net/http"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/certimate-go/certimate/pkg/core/accesschecker"
)

func probeAccess(ctx context.Context, access accessConfig) *core.AccessCheckResult {
	if access.Login == "" || access.Password == "" {
		return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
	}
	var body bytes.Buffer
	body.WriteString(`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><p:Login xmlns:p="http://g-hosting.cz/types"><login>`)
	if err := xml.EscapeText(&body, []byte(access.Login)); err != nil {
		return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
	}
	body.WriteString("<" + "/login><password>")
	if err := xml.EscapeText(&body, []byte(access.Password)); err != nil {
		return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
	}
	body.WriteString(`</password></p:Login></soap:Body></soap:Envelope>`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://g-hosting.cz/soap/cmd.php?soap_format=1", &body)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	req.Header.Set("SOAPAction", `"http://g-hosting.cz/wsdl#Login"`)
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("Accept", "application/json")
	client := accesschecker.HTTPClient()
	response, err := client.Do(req)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		return accesschecker.CredentialVerdict(response.StatusCode, "", nil)
	}
	var reply struct {
		Status  string `xml:"Body>Login_Container>response>status"`
		Session string `xml:"Body>Login_Container>response>data>ssid"`
	}
	if err := xml.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&reply); err != nil ||
		reply.Status != "ok" || reply.Session == "" {
		return accesschecker.Inconclusive(core.AccessCheckReasonRemoteError, core.AccessCheckItemStatusPassed, nil)
	}
	return accesschecker.Passed(nil)
}
