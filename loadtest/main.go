package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	baseURL := flag.String("url", "http://localhost:8000", "Target demo-app base URL")
	workers := flag.Int("workers", 5, "Number of concurrent worker goroutines")
	rps := flag.Int("rps", 10, "Target requests per second across all workers")
	duration := flag.Duration("duration", 60*time.Second, "Load test duration")
	chaos := flag.String("chaos", "", "Chaos mode: 'memory', 'error', 'latency', or 'cpu'")
	mb := flag.Int("mb", 30, "Megabytes to allocate when -chaos=memory")
	ms := flag.Int("ms", 350, "Artificial delay in milliseconds when -chaos=latency")
	enable := flag.Bool("enable", true, "Enable or disable flag when -chaos=error or -chaos=cpu")
	flag.Parse()

	// Pooled HTTP client so workers reuse TCP keep-alive sockets instead of opening new ones per request
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 100,
			IdleConnTimeout:     30 * time.Second,
		},
	}

	// Mode 1: One-shot chaos fault injection
	if *chaos != "" {
		triggerChaos(client, *baseURL, *chaos, *mb, *ms, *enable)
		return
	}

	// Mode 2: Concurrent baseline traffic generator
	runLoadTest(client, *baseURL, *workers, *rps, *duration)
}

func triggerChaos(client *http.Client, baseURL, mode string, mb, ms int, enable bool) {
	var endpoint string
	switch mode {
	case "memory":
		endpoint = fmt.Sprintf("%s/chaos/memory?mb=%d", baseURL, mb)
	case "error":
		endpoint = fmt.Sprintf("%s/chaos/error?enable=%t", baseURL, enable)
	case "latency":
		endpoint = fmt.Sprintf("%s/chaos/latency?ms=%d", baseURL, ms)
	case "cpu":
		endpoint = fmt.Sprintf("%s/chaos/cpu?enable=%t", baseURL, enable)
	default:
		fmt.Printf("Unknown chaos mode %q (use 'memory', 'error', 'latency', or 'cpu')\n", mode)
		os.Exit(1)
	}

	req, err := http.NewRequest(http.MethodPost, endpoint, nil)
	if err != nil {
		fmt.Printf("Failed to build chaos request: %v\n", err)
		os.Exit(1)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Close = true // Do not reuse TCP socket across pods behind a LoadBalancer

	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("Chaos request failed: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("[CHAOS %s] HTTP %d -> %s\n", mode, resp.StatusCode, string(body))
}

func runLoadTest(client *http.Client, baseURL string, workers, rps int, duration time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()

	// Graceful stop on Ctrl+C
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	go func() {
		<-sigCh
		fmt.Println("\nStopping load generator...")
		cancel()
	}()

	var okCount, errCount, netErrCount atomic.Uint64
	var wg sync.WaitGroup

	// Rate limiter channel fed by a steady ticker
	jobs := make(chan struct{}, workers*2)
	interval := time.Second / time.Duration(max(1, rps))
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	go func() {
		for {
			select {
			case <-ctx.Done():
				close(jobs)
				return
			case <-ticker.C:
				select {
				case jobs <- struct{}{}:
				default: // Drop tick if all workers are saturated
				}
			}
		}
	}()

	target := baseURL + "/api/work"
	fmt.Printf("Sending ~%d RPS to %s with %d goroutines for %s...\n", rps, target, workers, duration)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range jobs {
				resp, err := client.Get(target)
				if err != nil {
					netErrCount.Add(1)
					continue
				}
				// Drain body so the underlying TCP connection can be reused in the pool
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()

				if resp.StatusCode == http.StatusOK {
					okCount.Add(1)
				} else {
					errCount.Add(1)
				}
			}
		}()
	}

	wg.Wait()
	fmt.Printf("Done | 200 OK: %d | 5xx/Other: %d | Network Errors: %d\n",
		okCount.Load(), errCount.Load(), netErrCount.Load())
}
