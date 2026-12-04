package hooks

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/colortokens/terraform-provider-xshield/internal/sdk/models/shared"
)

// Xshield refuses a signed request whose date is ten seconds old; a key service that throttles its signing can
// take longer than that.
const (
	signedDateFreshness   = 5 * time.Second
	signingsForAFreshDate = 3
)

type AuthenticationHook struct {
	now func() time.Time
}

func (ah *AuthenticationHook) clock() time.Time {
	if ah.now != nil {
		return ah.now()
	}
	return time.Now()
}

func (ah *AuthenticationHook) BeforeRequest(hookCtx BeforeRequestContext, req *http.Request) (*http.Request, error) {

	secSource, err := hookCtx.SecuritySource(hookCtx.Context)
	if err != nil {
		return nil, err
	}

	if federated, ok := secSource.(shared.AccessTokenSource); ok {
		token, err := federated.AccessToken(req.Context())
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return req, nil
	}

	pkiSigningMaterial, ok := secSource.(shared.ConfigurationProvider)
	if !ok {
		return nil, errors.New("invalid security source configuration")
	}

	err = ah.signRequest(req, pkiSigningMaterial)
	if err != nil {
		return nil, err
	}

	return req, nil
}

func (ah *AuthenticationHook) signRequest(req *http.Request, signingMaterial shared.ConfigurationProvider) error {

	signatureHeaders := []string{
		"(request-target)",
		"date",
		"host"}

	prepareBodyForSigningIfPresent(req, &signatureHeaders)

	var date, signature string
	for signings := 1; ; signings++ {
		signedAt := ah.clock().UTC().Truncate(time.Second)
		date = signedAt.Format(http.TimeFormat)
		signatureMaterial := []string{
			fmt.Sprintf("(request-target): %s %s", strings.ToLower(req.Method), req.URL.RequestURI()),
			fmt.Sprintf("date: %s", date),
			fmt.Sprintf("host: %s", signedHost(req.Host)),
			fmt.Sprintf("x-content-sha256: %s", req.Header.Get("x-content-sha256"))}

		var err error
		if signature, err = calculateSignature(req.Context(), signatureMaterial, signingMaterial); err != nil {
			return err
		}
		signingTime := ah.clock().Sub(signedAt)
		if signingTime <= signedDateFreshness {
			break
		}
		if signings == signingsForAFreshDate {
			return fmt.Errorf("the key service took %s to sign the request, %d times running, so Xshield would refuse its "+
				"signed date as too old. The key service is throttling its signing: raise its request quota for the key, or "+
				"run fewer operations at once (terraform -parallelism)", signingTime.Round(time.Second), signings)
		}
	}

	req.Header.Set("Authorization", fmt.Sprintf(`Signature version="1",keyId="%s::%s::%s",algorithm="rsa-sha256",headers="%s",signature="%s"`, signingMaterial.TenancyId(), signingMaterial.PrincipalId(), signingMaterial.FingerPrint(), strings.Join(signatureHeaders, " "), signature))
	req.Header.Set("date", date)
	req.Header.Set("host", req.Host)

	return nil
}

// signedHost drops any port, because the API gateway checks the signature against the host without it.
func signedHost(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		return name
	}
	return host
}

func calculateSignature(ctx context.Context, signatureMaterial []string, signingMaterial shared.ConfigurationProvider) (string, error) {
	hash := sha256.New()
	hash.Write([]byte(strings.Join(signatureMaterial, "\n")))
	hashed := hash.Sum(nil)

	if remote, ok := signingMaterial.(shared.RemoteSigner); ok {
		unencodedSig, err := remote.SignSHA256Digest(ctx, hashed)
		if err != nil {
			return "", fmt.Errorf("signing the request with the key service: %w", err)
		}
		return base64.RawStdEncoding.EncodeToString(unencodedSig), nil
	}

	privateKey, err := signingMaterial.KeyLoader().LoadKey()
	if err != nil {
		return "", err
	}

	var unencodedSig []byte
	unencodedSig, e := rsa.SignPSS(rand.Reader, privateKey, crypto.SHA256, hashed, nil)
	if e != nil {
		return "", fmt.Errorf("can not compute signature while signing the request %s: ", e.Error())
	}

	return base64.RawStdEncoding.EncodeToString(unencodedSig), nil
}

func prepareBodyForSigningIfPresent(req *http.Request, sigHeaders *[]string) error {
	hash := sha256.New()
	if req.Body == nil || req.ContentLength == 0 {
		hash.Write([]byte(base64.StdEncoding.EncodeToString([]byte("nil"))))
	} else {
		buf := new(bytes.Buffer)
		buf.ReadFrom(req.Body)
		if buf.Len() > 0 {
			bodyB64 := base64.StdEncoding.EncodeToString(buf.Bytes())
			hash.Write([]byte(bodyB64))
			// Rewind the body back to the beginning for further reading
			req.Body = io.NopCloser(bytes.NewReader(buf.Bytes()))
		}
	}

	*sigHeaders = append(*sigHeaders, "x-content-sha256")
	req.Header.Set("x-content-sha256", base64.StdEncoding.EncodeToString(hash.Sum(nil)))
	return nil
}
