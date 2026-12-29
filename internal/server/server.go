package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/nishitjha/tailfail/internal/store"
)

func Handler(devices *store.Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("POST /v1/devices", func(w http.ResponseWriter, r *http.Request) {
		clientID, ok := requireClient(w, r, devices)
		if !ok {
			return
		}
		var input struct {
			Name      string `json:"name"`
			PublicKey string `json:"public_key"`
		}
		decoder := json.NewDecoder(r.Body)
		if err := decoder.Decode(&input); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(input.Name) == "" {
			http.Error(w, "name is required", http.StatusBadRequest)
			return
		}
		publicKey, err := base64.StdEncoding.DecodeString(input.PublicKey)
		if err != nil || len(publicKey) != 32 {
			http.Error(w, "public_key must be base64 encoding of 32 bytes", http.StatusBadRequest)
			return
		}
		device, err := devices.RegisterDevice(clientID, input.Name, input.PublicKey)
		if errors.Is(err, store.ErrDuplicatePublicKey) {
			http.Error(w, "public_key already registered", http.StatusConflict)
			return
		}
		if errors.Is(err, store.ErrClientHasDevice) {
			http.Error(w, "client already has a device", http.StatusConflict)
			return
		}
		if err != nil {
			log.Printf("register device: %v", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			ID        int64  `json:"id"`
			Name      string `json:"name"`
			PublicKey string `json:"public_key"`
			VPNIP     string `json:"vpn_ip"`
		}{
			ID: device.ID, Name: device.Name, PublicKey: device.PublicKey, VPNIP: device.VPNIP,
		})
	})
	mux.HandleFunc("GET /v1/devices", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireClient(w, r, devices); !ok {
			return
		}
		registered, err := devices.ListDevices()
		if err != nil {
			log.Printf("list devices: %v", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, registered)
	})
	return mux
}

func Serve(dbPath, listenAddress string) error {
	devices, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	fmt.Printf("Starting server on %s...\n", listenAddress)
	err = http.ListenAndServe(listenAddress, Handler(devices))
	return errors.Join(err, devices.Close())
}

func requireClient(w http.ResponseWriter, r *http.Request, devices *store.Store) (int64, bool) {
	clientID, err := authenticatedClientID(r, devices)
	if errors.Is(err, store.ErrUnknownToken) || errors.Is(err, errInvalidAuthorization) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return 0, false
	}
	if err != nil {
		log.Printf("authenticate client: %v", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return 0, false
	}
	return clientID, true
}

var errInvalidAuthorization = errors.New("invalid authorization header")

func authenticatedClientID(r *http.Request, devices *store.Store) (int64, error) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return 0, errInvalidAuthorization
	}
	token, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil || len(token) != 32 {
		return 0, errInvalidAuthorization
	}
	hash := sha256.Sum256(token)
	return devices.ClientIDForToken(hex.EncodeToString(hash[:]))
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	body, err := json.Marshal(value)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := w.Write(append(body, '\n')); err != nil {
		log.Printf("write JSON response: %v", err)
	}
}
