package app

import (
	"fmt"

	tacenvaapp "github.com/tacenva/tacenva-core/app"
	corebackup "github.com/tacenva/tacenva-core/backup"
	"github.com/tacenva/tacenva-core/config"
	tacpassapp "github.com/tacenva/tacpass-core/app"
	"gorm.io/gorm"
)

type Dependencies struct {
	Tacenva  *tacenvaapp.Services
	Tacpassd *tacpassapp.RemoteServices
}

func Bootstrap(
	cfg *config.Config,
	appDB *gorm.DB,
	cancelRestore bool,
) (*Dependencies, error) {
	// Apply pending restore unless cancellation is requested.
	if !cancelRestore {
		if err := corebackup.ApplyPendingRestore(cfg.BaseDir); err != nil {
			return nil, fmt.Errorf(
				"apply pending restore: %w",
				err,
			)
		}
	}

	// Database migration.
	if err := tacpassapp.Migrate(appDB); err != nil {
		return nil, fmt.Errorf(
			"migrate database: %w",
			err,
		)
	}

	// Open backup database.
	backupDB, err := OpenSQLite(
		cfg.BackupDBFilepath(),
	)
	if err != nil {
		return nil, err
	}

	// Initialize Tacenva services.
	tacenvaService, err := tacenvaapp.NewServices(
		appDB,
		backupDB,
		cfg,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"initialize tacenva services: %w",
			err,
		)
	}

	// Initialize Tacpass services.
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

	return &Dependencies{
		Tacenva:  tacenvaService,
		Tacpassd: tacpassServices,
	}, nil
}
