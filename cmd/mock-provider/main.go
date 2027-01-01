// Command mock-provider is a fake LLM provider for trying the gateway on a
// laptop. It answers every chat request by repeating what it received, so
// you can see exactly which text the gateway let through. It is not a
// model, it needs no key, and it must not be exposed to a network.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
)

func handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var req struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var seen []string
		for _, m := range req.Messages {
			seen = append(seen, m.Role+": "+m.Content)
		}
		reply := map[string]any{
			"id": "mock-1", "object": "chat.completion", "model": req.Model,
			"choices": []map[string]any{{
				"index": 0, "finish_reason": "stop",
				"message": map[string]string{"role": "assistant", "content": "MOCK PROVIDER received -> " + strings.Join(seen, " | ")},
			}},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	})
	return mux
}

func main() {
	listen := flag.String("listen", "127.0.0.1:9090", "address to listen on")
	flag.Parse()
	fmt.Fprintf(os.Stderr, "mock provider on http://%s/v1/chat/completions (for local tests only)\n", *listen)
	log.Fatal(http.ListenAndServe(*listen, handler()))
}
