package app

import (
	"fmt"
	"net/http"

	tacenvaapp "github.com/tacenva/tacenva-core/app"
	"github.com/tacenva/tacenva-core/config"
	tacpassapp "github.com/tacenva/tacpass-core/app"
	"github.com/tacenva/tacpassd/feature/accesscontrol"
	"github.com/tacenva/tacpassd/feature/auth"
	backuphandler "github.com/tacenva/tacpassd/feature/backup"
	"github.com/tacenva/tacpassd/feature/vault"
	"github.com/tacenva/tacpassd/mdns"
	"github.com/tacenva/tacpassd/middleware"
	"github.com/tacenva/tacpassd/server"
	"github.com/tacenva/tacpassd/tls"
	"github.com/tacenva/tacpassd/vpn"
)

func Serve(
	cfg *config.Config,
	tacenvaService *tacenvaapp.Services,
	tacpassService *tacpassapp.RemoteServices,
) error {
	authHandler := auth.NewHandler(
		tacenvaService.Auth,
		cfg,
	)

	accesscontrolHandler := accesscontrol.NewHandler(
		tacpassService.AccessControl,
		cfg,
	)

	vaultHandler := vault.NewHandler(
		tacpassService.Vault,
		tacpassService.VaultRecord,
		cfg,
	)

	authMiddleware := middleware.NewAuth(
		tacenvaService.Auth,
	)

	backupHandler := backuphandler.NewHandler(
		tacpassService.Backup,
		cfg,
	)

	router := server.NewRouter(
		authMiddleware,
		authHandler,
		accesscontrolHandler,
		vaultHandler,
		backupHandler,
	)

	var handler http.Handler = router.Mux

	handler = middleware.Debug(handler)

	if err := EnsureTLS(cfg); err != nil {
		return err
	}

	httpServer := server.New(
		fmt.Sprintf(
			"0.0.0.0:%d",
			cfg.Server.Port,
		),
		handler,
	)

	// LAN discovery.
	mdnsServer, err := mdns.Start(
		cfg.Server.Hostname,
		cfg.Server.Port,
	)
	if err != nil {
		return fmt.Errorf(
			"start mdns: %w",
			err,
		)
	}

	defer mdnsServer.Shutdown()

	fmt.Printf(
		"mDNS service started: %s.local:%d\n",
		cfg.Server.Hostname,
		cfg.Server.Port,
	)

	// VPN discovery.
	vpnServer, err := vpn.Start(
		"tun0",
		cfg.Server.Hostname,
		cfg.Server.Port,
	)
	if err != nil {
		fmt.Printf(
			"VPN discovery disabled: %v\n",
			err,
		)
	} else {
		defer vpnServer.Shutdown()

		fmt.Printf(
			"VPN discovery service started: tun0:%d\n",
			vpn.DiscoveryPort,
		)
	}

	return httpServer.Run(
		cfg.TLSCertPath(),
		cfg.TLSKeyPath(),
	)
}

func EnsureTLS(
	cfg *config.Config,
) error {
	if err := tls.GenerateSelfSignedCert(
		cfg.TLSCertPath(),
		cfg.TLSKeyPath(),
		cfg.Server.Hostname,
	); err != nil {
		return fmt.Errorf(
			"generate tls certificate: %w",
			err,
		)
	}

	return nil
}
