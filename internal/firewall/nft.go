package firewall

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// NFTExecutor applies rulesets by invoking the nft binary with fixed
// arguments. Rulesets are written to a 0600 temporary file and removed
// after the call; no user-controlled text ever becomes a shell argument.
type NFTExecutor struct {
	BinPath string
}

// NewNFTExecutor returns an executor for the platform nft binary. It
// fails fast on non-Linux hosts.
func NewNFTExecutor() (*NFTExecutor, error) {
	if runtime.GOOS != "linux" {
		return nil, ErrUnavailable
	}
	return &NFTExecutor{BinPath: "nft"}, nil
}

// Available implements Executor.
func (e *NFTExecutor) Available(ctx context.Context) error {
	if runtime.GOOS != "linux" {
		return ErrUnavailable
	}
	cmd := exec.CommandContext(ctx, e.BinPath, "--version")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft binary check: %w", err)
	}
	return nil
}

// Apply implements Executor: the ruleset is handed to nft -f as a
// temporary file.
func (e *NFTExecutor) Apply(ctx context.Context, ruleset string) error {
	file, err := os.CreateTemp("", "quietgateway-nft-*.nft")
	if err != nil {
		return fmt.Errorf("create ruleset temp file: %w", err)
	}
	path := file.Name()
	defer os.Remove(path)
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return fmt.Errorf("restrict ruleset file: %w", err)
	}
	if _, err := file.WriteString(ruleset); err != nil {
		file.Close()
		return fmt.Errorf("write ruleset: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close ruleset file: %w", err)
	}
	cmd := exec.CommandContext(ctx, e.BinPath, "-f", path)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft apply: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

// Delete implements Executor via the delete-table snippet.
func (e *NFTExecutor) Delete(ctx context.Context) error {
	return e.Apply(ctx, DeleteTableSnippet())
}

// FlushSSHSets implements Executor via the flush snippet.
func (e *NFTExecutor) FlushSSHSets(ctx context.Context) error {
	return e.Apply(ctx, FlushSSHSetsSnippet())
}

var _ Executor = (*NFTExecutor)(nil)
