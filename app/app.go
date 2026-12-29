package app

import (
	"fmt"

	"github.com/tacenva/tacenva-core/config"
)

func Run(dev bool) error {
	cfg, err := config.LoadOrCreate(dev)
	if err != nil {
		return err
	}

	appDB, err := OpenSQLite(cfg.AppDBFilepath())
	if err != nil {
		return err
	}

	commands, err := ParseCommands()
	if err != nil {
		return err
	}

	if commands.Version {
		fmt.Println(Version)
		return nil
	}

	if err := ValidateCommands(commands); err != nil {
		return err
	}

	dependencies, err := Bootstrap(
		cfg,
		appDB,
		commands.CancelRestore,
	)
	if err != nil {
		return err
	}

	if err := ExecuteCommand(cfg, dependencies, commands); err != nil {
		return err
	}

	return Serve(
		cfg,
		dependencies.Tacenva,
		dependencies.Tacpassd,
	)
}
