/*
tunnel.go implements `weft tunnel`: register tunnels from command-line URL
pairs or from a --config file, and keep them registered (see src/runner).
--replica lets several clients serve one route for redundancy.
*/
package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/aquaduct-dev/weft/src/auth"
	"github.com/aquaduct-dev/weft/src/runner"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

var tunnelCmd = &cobra.Command{
	Use:   "tunnel [weft://connection-secret@server-ip] [local url] [remote url] ... | tunnel --config tunnels.json",
	Short: "Run the Weft tunnel",
	Long: `Run one or more Weft tunnels.

Given a server and local/remote URL pairs, registers those tunnels and keeps
them registered: if the server forgets a tunnel (for example after it
restarts) the client registers it again instead of exiting.

With --config, runs every tunnel listed in a JSON file and follows the file as
it changes, adding, removing and replacing tunnels without a restart. A tunnel
that fails is retried on its own; it never stops the others.

With --replica, several clients may serve the same route at once, for
redundancy: the server spreads connections across them and fails over when one
goes away. Every client of a tunnel must agree on --replica and on the route.`,
	Args: func(cmd *cobra.Command, args []string) error {
		if cfg, _ := cmd.Flags().GetString("config"); cfg != "" {
			if len(args) != 0 {
				return fmt.Errorf("--config takes no positional arguments")
			}
			return nil
		}
		if len(args) < 3 || (len(args)-1)%2 != 0 {
			return fmt.Errorf("arguments must be: server src dst [src dst ...]")
		}
		return nil
	},
	Run: func(command *cobra.Command, args []string) {
		// F-10: propagate the optional pinned fingerprint to the auth pkg
		// before any login attempt so the /login TLS handshake uses it.
		if fp, _ := command.Flags().GetString("server-fingerprint"); fp != "" {
			auth.PinnedFingerprint = fp
		}
		instanceID, _ := command.Flags().GetString("instance-id")
		if instanceID == "" {
			instanceID = runner.NewInstanceID()
		}

		if cfgPath, _ := command.Flags().GetString("config"); cfgPath != "" {
			runFromConfig(command, cfgPath, instanceID)
			return
		}

		tunnelNameFlag, _ := command.Flags().GetString("tunnel-name")
		retriesFlag, _ := command.Flags().GetInt("retries")
		replica, _ := command.Flags().GetBool("replica")

		// Read TLS cert/key flags (test-only) and load them into memory if provided.
		tlsCertPath, _ := command.Flags().GetString("tls-cert")
		tlsKeyPath, _ := command.Flags().GetString("tls-key")
		var tlsCertPEM, tlsKeyPEM []byte
		if tlsCertPath != "" || tlsKeyPath != "" {
			if tlsCertPath == "" || tlsKeyPath == "" {
				log.Fatal().Msg("both --tls-cert and --tls-key must be provided together")
			}
			var err error
			if tlsCertPEM, err = os.ReadFile(tlsCertPath); err != nil {
				log.Fatal().Err(err).Msg("failed to read tls-cert file")
			}
			if tlsKeyPEM, err = os.ReadFile(tlsKeyPath); err != nil {
				log.Fatal().Err(err).Msg("failed to read tls-key file")
			}
		}

		var runners []*runner.Runner
		for i := 1; i < len(args); i += 2 {
			localStr, remoteStr := args[i], args[i+1]

			// An explicit --tunnel-name applies only to a single tunnel;
			// otherwise names are derived from the URLs.
			name := tunnelNameFlag
			if len(args) > 3 || name == "" {
				if tunnelNameFlag != "" && i == 1 {
					log.Warn().Msg("Ignoring --tunnel-name flag because multiple tunnels are being created")
				}
				h := sha256.Sum256([]byte(localStr + "|" + remoteStr))
				name = hex.EncodeToString(h[:10])
			}

			r := runner.New(runner.Spec{
				Name:       name,
				Server:     args[0],
				Local:      localStr,
				Remote:     remoteStr,
				Replica:    replica,
				Retries:    retriesFlag,
				TLSCertPEM: tlsCertPEM,
				TLSKeyPEM:  tlsKeyPEM,
			}, instanceID)
			// The first registration must work, so a typo fails at once;
			// after that the runner re-registers whenever it has to.
			if err := r.Start(true); err != nil {
				for _, started := range runners {
					started.Stop()
				}
				log.Fatal().Err(err).Str("local", localStr).Str("remote", remoteStr).Msg("Failed to start tunnel")
			}
			runners = append(runners, r)
		}

		waitForSignal()
		log.Info().Msg("Shutting down tunnels...")
		var wg sync.WaitGroup
		for _, r := range runners {
			wg.Add(1)
			go func(r *runner.Runner) {
				defer wg.Done()
				r.Stop()
			}(r)
		}
		wg.Wait()
		os.Exit(0)
	},
}

// runFromConfig runs the tunnels in a config file until SIGINT/SIGTERM.
func runFromConfig(command *cobra.Command, cfgPath, instanceID string) {
	interval, _ := command.Flags().GetDuration("config-poll")
	healthAddr, _ := command.Flags().GetString("health-addr")

	m := runner.NewManager(cfgPath, instanceID, interval)
	if healthAddr != "" {
		srv := &http.Server{Addr: healthAddr, Handler: runner.HealthHandler(m), ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatal().Err(err).Str("addr", healthAddr).Msg("health server failed")
			}
		}()
		log.Info().Str("addr", healthAddr).Msg("Serving /healthz, /readyz and /status")
	}
	log.Info().Str("config", cfgPath).Str("instance", instanceID).Msg("Running tunnels from config")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.Run(ctx)
	}()
	waitForSignal()
	log.Info().Msg("Shutting down tunnels...")
	cancel()
	<-done
	os.Exit(0)
}

func waitForSignal() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGINT, syscall.SIGTERM)
	<-c
}

func init() {
	// Register the tunnel-name flag so users can set a logical name for the tunnel.
	tunnelCmd.Flags().String("tunnel-name", "", "Logical name for the tunnel (defaults to sha256(local|remote) if not set)")
	// Register the retries flag
	tunnelCmd.Flags().IntP("retries", "r", 3, "Maximum number of healthcheck failures in window before the tunnel shuts down")
	// TLS certificate and key to present on the remote endpoint. These are intended
	// for tests that want to present a custom certificate without relying on ACME.
	tunnelCmd.Flags().String("tls-cert", "", "Path to TLS certificate file to present on remote HTTPS endpoint (test-only)")
	tunnelCmd.Flags().String("tls-key", "", "Path to TLS private key file to present on remote HTTPS endpoint (test-only)")
	// F-10: optional out-of-band-verified server cert fingerprint. When set,
	// the initial /login HTTPS handshake is pinned against this hash instead
	// of skipping verification entirely.
	tunnelCmd.Flags().String("server-fingerprint", "", "sha256 hex fingerprint of the server's TLS certificate; if set, the initial /login handshake is pinned against this value")
	tunnelCmd.Flags().Bool("replica", false, "Allow several clients to serve this route at once, for redundancy. Every client of the tunnel must set it the same way and serve the same route")
	tunnelCmd.Flags().String("instance-id", "", "Identify this replica to the server (default: host name plus a random suffix)")
	tunnelCmd.Flags().String("config", "", "Run the tunnels listed in this JSON file and follow changes to it")
	tunnelCmd.Flags().Duration("config-poll", 5*time.Second, "How often to re-read --config")
	tunnelCmd.Flags().String("health-addr", "", "With --config, serve /healthz, /readyz and /status on this address (e.g. :8080)")
	rootCmd.AddCommand(tunnelCmd)
}
