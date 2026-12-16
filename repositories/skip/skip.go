// Package skip reads keys from a SKIP (Secure Key Integration Protocol) key provider.
package skip

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"runtime/secret"
	"strings"
	"time"
)

type skipResponse struct {
	KeyID string `json:"keyId"`
	Key   string `json:"key"`
}

type Repository struct {
	baseURL          string
	remoteSystemID   string
	maxRetries       int
	backoffBaseDelay time.Duration
	bound            time.Duration
	conn             *http.Client
}

func NewRepository(url, remoteSystemID string, timeout time.Duration, maxRetries int, backoffBaseDelay, bound time.Duration, cert, key, cacert string) *Repository {
	cleanBaseURL := strings.TrimRight(url, "/")

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		Proxy: http.ProxyFromEnvironment,
	}
	if cert != "" || key != "" || cacert != "" {
		if cert == "" || key == "" || cacert == "" {
			slog.Error("set all of cert, key and cacert, or none of them")
			os.Exit(1)
		}

		clientCert, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			slog.Error("failed to load the SKIP client certificate", "cert", cert, "key", key, "err", err)
			os.Exit(1)
		}
		tr.TLSClientConfig.Certificates = []tls.Certificate{clientCert}

		caCert, err := os.ReadFile(cacert)
		if err != nil {
			slog.Error("failed to read the SKIP CA certificate", "cacert", cacert, "err", err)
			os.Exit(1)
		}

		caCertPool := x509.NewCertPool()
		if !caCertPool.AppendCertsFromPEM(caCert) {
			slog.Error("the SKIP CA certificate holds no PEM certificate", "cacert", cacert)
			os.Exit(1)
		}
		tr.TLSClientConfig.RootCAs = caCertPool
	}

	return &Repository{
		baseURL:          cleanBaseURL,
		remoteSystemID:   remoteSystemID,
		maxRetries:       maxRetries,
		backoffBaseDelay: backoffBaseDelay,
		bound:            bound,
		conn: &http.Client{
			Timeout:   timeout,
			Transport: tr,
		},
	}
}

// skipRequest performs one SKIP request, retrying transient failures.
func (r *Repository) skipRequest(requestURL string, retryNotFound bool) (string, []byte, error) {
	ctx := context.Background()
	if r.bound > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.bound)
		defer cancel()
	}

	retries := r.maxRetries
	delay := r.backoffBaseDelay

	var res *http.Response
	var lastStatus int
	var lastErr error
	attempts := 0
	const maxNotFoundRetryDelay = time.Second

	for ctx.Err() == nil {
		attempts++

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
		if err != nil {
			return "", nil, fmt.Errorf("build SKIP request: %w", err)
		}

		res, err = r.conn.Do(req)
		if err != nil {
			if res != nil {
				lastStatus = res.StatusCode
				_ = res.Body.Close()
				res = nil
			}
			lastErr = err
		} else if res.StatusCode == http.StatusOK {
			break
		} else {
			lastStatus = res.StatusCode
			_ = res.Body.Close()
			res = nil
		}

		notFound := err == nil && lastStatus == http.StatusBadRequest && retryNotFound
		retry := err != nil || lastStatus >= http.StatusInternalServerError || notFound
		if !retry {
			break
		}

		// A 400 on GetKeyByID can mean the peer KP has not received the key yet.
		// Keep polling until the bound expires; other failures use maxRetries.
		if !notFound || r.bound <= 0 {
			if attempts > retries {
				break
			}
		}

		attrs := []any{"attempt", attempts, "retry_in", delay}
		if lastStatus != 0 {
			attrs = append(attrs, "status", lastStatus)
		}
		slog.Warn("SKIP request failed, retrying", attrs...)

		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}

		if notFound && r.bound > 0 {
			if delay < maxNotFoundRetryDelay {
				delay *= 2
				if delay > maxNotFoundRetryDelay {
					delay = maxNotFoundRetryDelay
				}
			}
		} else {
			delay *= 2
		}
	}

	if res == nil {
		if ctx.Err() != nil {
			return "", nil, fmt.Errorf("SKIP key provider did not answer within %s", r.bound)
		}
		if lastStatus != 0 {
			return "", nil, fmt.Errorf("SKIP key provider returned status %d after %d attempt(s)", lastStatus, attempts)
		}
		if lastErr != nil {
			return "", nil, fmt.Errorf("SKIP request failed: %w", lastErr)
		}
		return "", nil, fmt.Errorf("SKIP request failed")
	}
	defer func() { _ = res.Body.Close() }()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return "", nil, fmt.Errorf("read SKIP response: %w", err)
	}
	defer clear(body)

	var skipResp skipResponse
	if err := json.Unmarshal(body, &skipResp); err != nil {
		return "", nil, fmt.Errorf("parse SKIP response: %w", err)
	}
	if skipResp.KeyID == "" || skipResp.Key == "" {
		return "", nil, fmt.Errorf("SKIP response has an empty key or keyID")
	}
	if len(skipResp.KeyID) != 32 {
		return "", nil, fmt.Errorf("SKIP response has an invalid keyID")
	}
	if _, err := hex.DecodeString(skipResp.KeyID); err != nil {
		return "", nil, fmt.Errorf("SKIP response has an invalid keyID")
	}

	var rawKey []byte
	var decodeErr error

	secret.Do(func() {
		rawKey, decodeErr = hex.DecodeString(skipResp.Key)
	})
	if decodeErr != nil {
		return "", nil, fmt.Errorf("decode hex key: %w", decodeErr)
	}
	if len(rawKey) != 32 {
		return "", nil, fmt.Errorf("invalid key length: got %d bytes, expected 32", len(rawKey))
	}

	return skipResp.KeyID, rawKey, nil
}

func (r *Repository) GetNewKey() (string, []byte, error) {
	requestURL := r.baseURL + "/key?remoteSystemID=" + url.QueryEscape(r.remoteSystemID)
	keyID, key, err := r.skipRequest(requestURL, false)
	if err != nil {
		return "", nil, fmt.Errorf("get new key: %w", err)
	}
	return keyID, key, nil
}

func (r *Repository) GetKeyByID(keyID string) ([]byte, error) {
	if keyID == "" {
		return nil, fmt.Errorf("keyID is empty")
	}

	if len(keyID) != 32 {
		return nil, fmt.Errorf("keyID must be 32 hex characters (128 bits)")
	}

	if _, err := hex.DecodeString(keyID); err != nil {
		return nil, fmt.Errorf("keyID is not a valid hex string")
	}

	requestURL := r.baseURL + "/key/" + url.PathEscape(keyID) + "?remoteSystemID=" + url.QueryEscape(r.remoteSystemID)
	_, key, err := r.skipRequest(requestURL, true)
	if err != nil {
		return nil, fmt.Errorf("get key by ID: %w", err)
	}

	return key, nil

}
