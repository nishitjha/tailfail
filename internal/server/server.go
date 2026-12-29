package server

import (
	"encoding/base64"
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
		fmt.Println("health check time")
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("POST /v1/devices", func(w http.ResponseWriter, r *http.Request) {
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
		device, err := devices.RegisterDevice(input.Name, input.PublicKey)
		if errors.Is(err, store.ErrDuplicatePublicKey) {
			http.Error(w, "public_key already registered", http.StatusConflict)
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

func Serve() error {
	devices, err := store.Open("tailfail.db")
	if err != nil {
		return err
	}
	fmt.Println("Starting server on port 8080...")
	err = http.ListenAndServe("127.0.0.1:8080", Handler(devices))
	return errors.Join(err, devices.Close())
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
