package skip

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// newTestRepo builds a Repository for testing using the standard constructor.
func newTestRepo(baseURL string, maxRetries int) *Repository {
	return NewRepository(
		baseURL,
		"test-system",
		2*time.Second,
		maxRetries,
		time.Millisecond,
		0,
		"", "", "",
	)
}

// TestRepository_GetNewKey_Success verifies the happy path for obtaining a new key.
func TestRepository_GetNewKey_Success(t *testing.T) {
	validKeyBytes := make([]byte, 32)
	for i := range validKeyBytes {
		validKeyBytes[i] = byte(i)
	}
	validKeyHex := hex.EncodeToString(validKeyBytes)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/key" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("remoteSystemID") != "test-system" {
			http.Error(w, "bad remoteSystemID", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(skipResponse{
			KeyID: "0102030405060708090a0b0c0d0e0f10",
			Key:   validKeyHex,
		})
	}))
	defer srv.Close()

	keyID, keyBytes, err := newTestRepo(srv.URL, 0).GetNewKey()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if keyID != "0102030405060708090a0b0c0d0e0f10" {
		t.Errorf("expected keyID '0102030405060708090a0b0c0d0e0f10', got '%s'", keyID)
	}
	if len(keyBytes) != 32 {
		t.Errorf("expected key length 32, got %d", len(keyBytes))
	}
}

// TestRepository_GetNewKeyParsesTheSpecKeyIDField checks the JSON field name used by SKIP.
func TestRepository_GetNewKeyParsesTheSpecKeyIDField(t *testing.T) {
	validKeyHex := hex.EncodeToString(make([]byte, 32))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"keyId":"0102030405060708090a0b0c0d0e0f10","key":%q}`, validKeyHex)
	}))
	defer srv.Close()

	keyID, keyBytes, err := newTestRepo(srv.URL, 0).GetNewKey()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if keyID != "0102030405060708090a0b0c0d0e0f10" {
		t.Errorf("expected keyID '0102030405060708090a0b0c0d0e0f10', got '%s'", keyID)
	}
	if len(keyBytes) != 32 {
		t.Errorf("expected key length 32, got %d", len(keyBytes))
	}
}

// TestRepository_EscapesRemoteSystemID verifies that the system id is sent as one query value.
func TestRepository_EscapesRemoteSystemID(t *testing.T) {
	const remoteSystemID = "site a&b"
	validKeyHex := hex.EncodeToString(make([]byte, 32))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("remoteSystemID"); got != remoteSystemID {
			http.Error(w, "bad remoteSystemID: "+got, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(skipResponse{
			KeyID: "0102030405060708090a0b0c0d0e0f10",
			Key:   validKeyHex,
		})
	}))
	defer srv.Close()

	repo := NewRepository(srv.URL, remoteSystemID, 2*time.Second, 0, time.Millisecond, 0, "", "", "")
	if _, _, err := repo.GetNewKey(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestRepository_GetKeyByID_Success verifies fetching a key by its hex ID.
func TestRepository_GetKeyByID_Success(t *testing.T) {
	validKeyBytes := make([]byte, 32)
	validKeyHex := hex.EncodeToString(validKeyBytes)
	validKeyIDHex := "0102030405060708090a0b0c0d0e0f10"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expectedPath := "/key/" + validKeyIDHex
		if r.URL.Path != expectedPath {
			http.Error(w, "not found path: "+r.URL.Path, http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("remoteSystemID") != "test-system" {
			http.Error(w, "bad remoteSystemID", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(skipResponse{
			KeyID: validKeyIDHex,
			Key:   validKeyHex,
		})
	}))
	defer srv.Close()

	keyBytes, err := newTestRepo(srv.URL, 0).GetKeyByID(validKeyIDHex)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keyBytes) != 32 {
		t.Errorf("expected key length 32, got %d", len(keyBytes))
	}
}

// TestRepository_Non200IsAnError checks that non-2xx server responses result in errors.
func TestRepository_Non200IsAnError(t *testing.T) {
	const secretBody = "SENSITIVE-BODY-CONTENT"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprint(w, secretBody)
	}))
	defer srv.Close()

	_, _, err := newTestRepo(srv.URL, 0).GetNewKey()
	if err == nil {
		t.Fatal("expected an error for 500 status, got nil")
	}
	if strings.Contains(err.Error(), secretBody) {
		t.Errorf("the response body reached the error: %v", err)
	}
}

// TestRepository_MalformedOrShortKey ensures invalid or incorrectly sized keys are rejected.
func TestRepository_MalformedOrShortKey(t *testing.T) {
	t.Run("MalformedHex", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(skipResponse{
				KeyID: "0102030405060708090a0b0c0d0e0f10",
				Key:   "not-a-valid-hex-string-xyz",
			})
		}))
		defer srv.Close()

		_, _, err := newTestRepo(srv.URL, 0).GetNewKey()
		if err == nil {
			t.Fatal("expected error for malformed hex key, got nil")
		}
	})

	t.Run("ShortKey", func(t *testing.T) {
		shortKeyHex := hex.EncodeToString([]byte("too-short"))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(skipResponse{
				KeyID: "0102030405060708090a0b0c0d0e0f10",
				Key:   shortKeyHex,
			})
		}))
		defer srv.Close()

		_, _, err := newTestRepo(srv.URL, 0).GetNewKey()
		if err == nil {
			t.Fatal("expected error for short key length, got nil")
		}
	})
}

// TestRepository_KeyIDValidation checks that empty or invalid hex key IDs are rejected early.
func TestRepository_KeyIDValidation(t *testing.T) {
	repo := newTestRepo("http://localhost", 0)

	t.Run("EmptyKeyID", func(t *testing.T) {
		if _, err := repo.GetKeyByID(""); err == nil {
			t.Fatal("expected error for empty keyID, got nil")
		}
	})

	t.Run("ShortKeyID", func(t *testing.T) {
		if _, err := repo.GetKeyByID(strings.Repeat("a", 31)); err == nil {
			t.Fatal("expected error for a 31-character keyID, got nil")
		}
	})

	t.Run("LongKeyID", func(t *testing.T) {
		if _, err := repo.GetKeyByID(strings.Repeat("a", 33)); err == nil {
			t.Fatal("expected error for a 33-character keyID, got nil")
		}
	})

	t.Run("InvalidHexKeyID", func(t *testing.T) {
		_, err := repo.GetKeyByID(strings.Repeat("z", 32))
		if err == nil {
			t.Fatal("expected error for a 32-character non-hex keyID, got nil")
		}
		if !strings.Contains(err.Error(), "not a valid hex string") {
			t.Fatalf("error %q does not report the hex validation failure", err)
		}
	})
}

// TestRepository_GetKeyByIDRetries400UntilKeyArrives simulates propagation delay between KPs.
func TestRepository_GetKeyByIDRetries400UntilKeyArrives(t *testing.T) {
	const keyID = "0102030405060708090a0b0c0d0e0f10"
	validKeyHex := hex.EncodeToString(make([]byte, 32))

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 3 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprint(w, `{"message":"key not found"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(skipResponse{KeyID: keyID, Key: validKeyHex})
	}))
	defer srv.Close()

	// maxRetries is deliberately lower than the number of 400 responses:
	// GetKeyByID must keep polling until the key arrives or the bound expires.
	repo := NewRepository(srv.URL, "test-system", 2*time.Second, 1, time.Millisecond, 2*time.Second, "", "", "")
	key, err := repo.GetKeyByID(keyID)
	if err != nil {
		t.Fatalf("GetKeyByID: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("key length = %d, want 32", len(key))
	}
	if got := calls.Load(); got < 4 {
		t.Fatalf("key provider got %d request(s), want at least 4", got)
	}
}

// TestRepository_GetNewKeyDoesNotRetry400 checks that a malformed new-key request is final.
func TestRepository_GetNewKeyDoesNotRetry400(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprint(w, `{"message":"bad request"}`)
	}))
	defer srv.Close()

	repo := NewRepository(srv.URL, "test-system", 2*time.Second, 5, time.Millisecond, 2*time.Second, "", "", "")
	if _, _, err := repo.GetNewKey(); err == nil {
		t.Fatal("expected an error for a 400 response, got nil")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("key provider got %d request(s), want 1", got)
	}
}

// TestRepository_GetKeyByIDRetries400UntilItsBound checks that persistent 400 responses stop at the bound.
func TestRepository_GetKeyByIDRetries400UntilItsBound(t *testing.T) {
	const keyID = "0102030405060708090a0b0c0d0e0f10"

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprint(w, `{"message":"key not found"}`)
	}))
	defer srv.Close()

	repo := NewRepository(srv.URL, "test-system", 2*time.Second, 0, time.Millisecond, 100*time.Millisecond, "", "", "")
	start := time.Now()
	if _, err := repo.GetKeyByID(keyID); err == nil {
		t.Fatal("expected an error after the bound expired, got nil")
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("GetKeyByID took %s, want about its 100ms bound", took)
	}
	if got := calls.Load(); got <= 1 {
		t.Fatalf("key provider got %d request(s), want repeated retries until the bound", got)
	}
}

// TestRepository_InvalidResponseKeyID ensures the key provider cannot return a malformed keyID.
func TestRepository_InvalidResponseKeyID(t *testing.T) {
	validKeyHex := hex.EncodeToString(make([]byte, 32))

	for _, tc := range []struct {
		name  string
		keyID string
	}{
		{name: "Empty", keyID: ""},
		{name: "Short", keyID: strings.Repeat("a", 31)},
		{name: "Long", keyID: strings.Repeat("a", 33)},
		{name: "NonHex", keyID: strings.Repeat("z", 32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(skipResponse{
					KeyID: tc.keyID,
					Key:   validKeyHex,
				})
			}))
			defer srv.Close()

			if _, _, err := newTestRepo(srv.URL, 0).GetNewKey(); err == nil {
				t.Fatal("expected an error for an invalid response keyID, got nil")
			}
		})
	}
}

// TestRepository_GivesUpWithinItsBound checks that the whole request is capped, retries included.
func TestRepository_GivesUpWithinItsBound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	repo := NewRepository(srv.URL, "test-system", 5*time.Second, 5, time.Millisecond, 200*time.Millisecond, "", "", "")
	start := time.Now()
	_, _, err := repo.GetNewKey()
	if err == nil {
		t.Fatal("expected an error against a hung key provider")
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("GetNewKey took %s against a hung key provider, want about its 200ms bound", took)
	}
}
