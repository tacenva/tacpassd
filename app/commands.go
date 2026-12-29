package app

import (
	"flag"
	"fmt"

	"github.com/tacenva/tacenva-core/config"
	tacenvaentity "github.com/tacenva/tacenva-core/entity"
	tacpassapp "github.com/tacenva/tacpass-core/app"
)

type Commands struct {
	InitAccess    string
	UserStatus    bool
	Backup        bool
	Restore       string
	CancelRestore bool
	Version       bool
}

func ParseCommands() (*Commands, error) {
	commands := &Commands{}

	flag.StringVar(
		&commands.InitAccess,
		"init-access",
		"",
		"init access group",
	)

	flag.BoolVar(
		&commands.UserStatus,
		"user-status",
		false,
		"change a user's status interactively (approve/revoke)",
	)

	flag.BoolVar(
		&commands.Backup,
		"backup",
		false,
		"create a backup",
	)

	flag.StringVar(
		&commands.Restore,
		"restore",
		"",
		"prepare restore from a checkpoint",
	)

	flag.BoolVar(
		&commands.CancelRestore,
		"cancel-restore",
		false,
		"cancel a pending restore",
	)

	flag.BoolVar(
		&commands.Version,
		"version",
		false,
		"show application version",
	)

	flag.Parse()

	return commands, nil
}

func ValidateCommands(commands *Commands) error {
	commandCount := 0

	if commands.InitAccess != "" {
		commandCount++
	}

	if commands.UserStatus {
		commandCount++
	}

	if commands.Backup {
		commandCount++
	}

	if commands.Restore != "" {
		commandCount++
	}

	if commands.CancelRestore {
		commandCount++
	}

	if commandCount > 1 {
		return fmt.Errorf(
			"only one command can be executed at a time",
		)
	}

	return nil
}

func ExecuteCommand(
	cfg *config.Config,
	dependencies *Dependencies,
	commands *Commands,
) error {
	services := dependencies.Tacpassd

	switch {
	case commands.InitAccess != "":
		return initAccess(
			services,
			cfg.SotID,
			commands.InitAccess,
		)

	case commands.UserStatus:
		return changeUserStatusInteractive(
			services,
			cfg.SotID,
		)

	case commands.Backup:
		return runBackup(services)

	case commands.Restore != "":
		return runRestore(
			services,
			commands.Restore,
		)

	case commands.CancelRestore:
		return cancelRestore(services)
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
