package app

import (
	"flag"
	"fmt"
	"net/http"

	tacenvaapp "github.com/tacenva/tacenva-core/app"
	corebackup "github.com/tacenva/tacenva-core/backup"
	"github.com/tacenva/tacenva-core/config"
	tacenvaentity "github.com/tacenva/tacenva-core/entity"
	tacpassapp "github.com/tacenva/tacpass-core/app"
	"github.com/tacenva/tacpassd/internal/feature/accesscontrol"
	"github.com/tacenva/tacpassd/internal/feature/auth"
	backuphandler "github.com/tacenva/tacpassd/internal/feature/backup"
	"github.com/tacenva/tacpassd/internal/feature/vault"
	"github.com/tacenva/tacpassd/internal/mdns"
	"github.com/tacenva/tacpassd/internal/middleware"
	"github.com/tacenva/tacpassd/internal/server"
	"github.com/tacenva/tacpassd/internal/tls"
	"github.com/tacenva/tacpassd/internal/vpn"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func Run(dev bool) error {
	initAccessCmd := flag.String(
		"init-access",
		"",
		"init access group",
	)

	userStatus := flag.Bool(
		"user-status",
		false,
		"change a user's status interactively (approve/revoke)",
	)

	backupCmd := flag.Bool(
		"backup",
		false,
		"create a backup",
	)

	restoreCmd := flag.String(
		"restore",
		"",
		"prepare restore from a checkpoint",
	)

	cancelRestoreCmd := flag.Bool(
		"cancel-restore",
		false,
		"cancel a pending restore",
	)

	version := flag.Bool(
		"version",
		false,
		"show application version",
	)

	flag.Parse()

	if *version {
		fmt.Println(Version)
		return nil
	}

	if err := validateCommands(
		*initAccessCmd,
		*userStatus,
		*backupCmd,
		*restoreCmd,
		*cancelRestoreCmd,
	); err != nil {
		return err
	}

	cfg, err := config.LoadOrCreate(dev)
	if err != nil {
		return err
	}

	// Do not apply a pending restore when cancellation is requested.
	if !*cancelRestoreCmd {
		if err := corebackup.ApplyPendingRestore(cfg.BaseDir); err != nil {
			return fmt.Errorf(
				"apply pending restore: %w",
				err,
			)
		}
	}

	appDB, err := OpenSQLite(
		cfg.AppDBFilepath(),
	)
	if err != nil {
		return err
	}

	if err := tacpassapp.Migrate(appDB); err != nil {
		return err
	}

	backupDB, err := OpenSQLite(
		cfg.BackupDBFilepath(),
	)
	if err != nil {
		return err
	}

	tacenvaService, err := tacenvaapp.NewServices(
		appDB,
		backupDB,
		cfg,
	)
	if err != nil {
		return err
	}

	tacpassServices := tacpassapp.NewRemoteServices(
		appDB,
		tacenvaService,
	)

	tacpassServices.Vault.SetConfig(
		cfg.VaultDir(nil),
	)

	tacpassServices.VaultRecord.SetConfig(
		cfg.VaultDir(nil),
		cfg.SotID,
	)

	switch {
	case *initAccessCmd != "":
		return initAccess(
			tacpassServices,
			cfg.SotID,
			*initAccessCmd,
		)

	case *userStatus:
		return changeUserStatusInteractive(
			tacpassServices,
			cfg.SotID,
		)

	case *backupCmd:
		return runBackup(tacpassServices)

	case *restoreCmd != "":
		return runRestore(
			tacpassServices,
			*restoreCmd,
		)

	case *cancelRestoreCmd:
		return cancelRestore(tacpassServices)
	}

	return serve(
		cfg,
		tacenvaService,
		tacpassServices,
	)
}

func validateCommands(
	initAccessCmd string,
	userStatus bool,
	backupCmd bool,
	restoreCmd string,
	cancelRestoreCmd bool,
) error {
	commandCount := 0

	if initAccessCmd != "" {
		commandCount++
	}

	if userStatus {
		commandCount++
	}

	if backupCmd {
		commandCount++
	}

	if restoreCmd != "" {
		commandCount++
	}

	if cancelRestoreCmd {
		commandCount++
	}

	if commandCount > 1 {
		return fmt.Errorf(
			"only one command can be executed at a time",
		)
	}

	return nil
}

func runBackup(
	services *tacpassapp.RemoteServices,
) error {
	fmt.Println("Preparing backup...")

	if err := services.Backup.Internal.Prepare(); err != nil {
		return fmt.Errorf(
			"prepare backup: %w",
			err,
		)
	}

	fmt.Println("Starting backup...")

	if _, err := services.Backup.Internal.StartBackup(); err != nil {
		return fmt.Errorf(
			"start backup: %w",
			err,
		)
	}

	fmt.Println("Backup started successfully.")

	return nil
}

func runRestore(
	services *tacpassapp.RemoteServices,
	checkpointName string,
) error {
	fmt.Printf(
		"Preparing restore from checkpoint %q...\n",
		checkpointName,
	)

	if err := services.Backup.Internal.PrepareRestore(
		checkpointName,
	); err != nil {
		return fmt.Errorf(
			"prepare restore: %w",
			err,
		)
	}

	fmt.Println("Starting restore...")

	if err := services.Backup.Internal.StartRestore(); err != nil {
		return fmt.Errorf(
			"start restore: %w",
			err,
		)
	}

	fmt.Println()
	fmt.Println("Restore prepared successfully.")
	fmt.Println("Restart tacpassd to apply the restore.")

	return nil
}

func cancelRestore(
	services *tacpassapp.RemoteServices,
) error {
	fmt.Println("Cancelling pending restore...")

	if err := services.Backup.Internal.CancelRestore(); err != nil {
		return fmt.Errorf(
			"cancel restore: %w",
			err,
		)
	}

	fmt.Println("Pending restore cancelled successfully.")

	return nil
}

func serve(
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

	var handler http.Handler = router

	handler = middleware.Debug(handler)

	if err := ensureTLS(cfg); err != nil {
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

func ensureTLS(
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

func OpenSQLite(
	path string,
) (*gorm.DB, error) {
	db, err := gorm.Open(
		sqlite.Open(path+"?_foreign_keys=on"),
		&gorm.Config{},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"open sqlite database: %w",
			err,
		)
	}

	return db, nil
}

func initAccess(
	services *tacpassapp.RemoteServices,
	sotID string,
	groupName string,
) error {
	keyPair, _, err := services.AccessControl.Internal.InitAccess(
		sotID,
		groupName,
	)
	if err != nil {
		return err
	}

	encodedKey, err := keyPair.EncodedKey()
	if err != nil {
		return fmt.Errorf(
			"encode secret key: %w",
			err,
		)
	}

	fmt.Println()
	fmt.Println("Access initialized successfully.")
	fmt.Println()
	fmt.Println("IMPORTANT: Copy and securely store your secret key.")
	fmt.Println("This key will only be displayed once and cannot be retrieved again.")
	fmt.Println()
	fmt.Println("Secret Key:")
	fmt.Println(encodedKey)
	fmt.Println()
	fmt.Println("Make sure you have copied and saved this key before continuing.")

	return nil
}

func changeUserStatusInteractive(
	services *tacpassapp.RemoteServices,
	sotID string,
) error {
	accessUnitList, err := services.AccessControl.Internal.AccessUnitList(
		sotID,
	)
	if err != nil {
		return err
	}

	if len(accessUnitList) == 0 {
		fmt.Println("no access unit found")
		return nil
	}

	fmt.Println("access units:")

	for i, accessUnit := range accessUnitList {
		fmt.Printf(
			"[%d] %s (%s)\n",
			i+1,
			accessUnit.Name,
			accessUnit.Level,
		)
	}

	accessUnitIndex, err := readSelection(
		"select access unit: ",
		len(accessUnitList),
	)
	if err != nil {
		return err
	}

	selectedUnit := accessUnitList[accessUnitIndex]

	userList, err := services.AccessControl.Internal.UserList(
		sotID,
		selectedUnit.ID,
	)
	if err != nil {
		return err
	}

	if len(userList) == 0 {
		fmt.Printf(
			"no users found for access unit %q\n",
			selectedUnit.Name,
		)
		return nil
	}

	fmt.Printf(
		"\nusers for access unit %q:\n",
		selectedUnit.Name,
	)

	for i, user := range userList {
		fmt.Printf(
			"[%d] %s (%s) status=%s\n",
			i+1,
			user.SotIdentity,
			user.ID,
			user.Status,
		)
	}

	userIndex, err := readSelection(
		"select user: ",
		len(userList),
	)
	if err != nil {
		return err
	}

	selectedUser := userList[userIndex]

	fmt.Println("\nselect action:")
	fmt.Println("[1] Approve")
	fmt.Println("[2] Revoke")

	actionIndex, err := readSelection(
		"select action: ",
		2,
	)
	if err != nil {
		return err
	}

	var (
		status  tacenvaentity.UserStatus
		message string
	)

	switch actionIndex {
	case 0:
		status = tacenvaentity.UserStatusApproved
		message = "approved"
	case 1:
		status = tacenvaentity.UserStatusRevoked
		message = "revoked"
	}

	if err := services.AccessControl.Internal.SetUserStatus(
		selectedUser.ID,
		status,
	); err != nil {
		return err
	}

	fmt.Printf(
		"\nuser %s: id=%s hostname=%s\n",
		message,
		selectedUser.ID,
		selectedUser.SotIdentity,
	)

	return nil
}

func readSelection(
	prompt string,
	max int,
) (int, error) {
	for {
		fmt.Print(prompt)

		var input int

		if _, err := fmt.Scanln(&input); err != nil {
			return 0, fmt.Errorf(
				"read selection: %w",
				err,
			)
		}

		if input < 1 || input > max {
			fmt.Printf(
				"invalid selection, choose 1-%d\n",
				max,
			)
			continue
		}

		return input - 1, nil
	}
}
