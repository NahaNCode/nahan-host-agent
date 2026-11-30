package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"time"
)

const backhaulHelper = "/usr/local/libexec/nahan-backhaul-premium/backhaul-premium.py"

func backhaulInterpreter(stat func(string) (os.FileInfo, error)) string {
	// Hosts can install Python 3.11 alongside an older system Python.
	const versioned = "/usr/bin/python3.11"
	if info, err := stat(versioned); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
		return versioned
	}
	return "/usr/bin/python3"
}

type backhaulDesired struct {
	ID       string   `json:"id"`
	Revision int64    `json:"revision"`
	Active   *bool    `json:"desired_active"`
	Role     string   `json:"role"`
	Address  string   `json:"listener_address"`
	Port     int      `json:"control_port"`
	Mappings []string `json:"mappings"`
}

type backhaulObservation struct {
	Revision        int64  `json:"revision"`
	State           string `json:"state"`
	PairFingerprint string `json:"pairFingerprint,omitempty"`
}

func applyBackhaul(ctx context.Context, desired backhaulDesired) backhaulObservation {
	failed := backhaulObservation{State: "failed"}
	input, err := json.Marshal(desired)
	if err != nil {
		return failed
	}
	cmd := exec.CommandContext(ctx, backhaulInterpreter(os.Stat), "-I", backhaulHelper, "reconcile", desired.ID)
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	var result struct {
		State           string `json:"unitState"`
		PairFingerprint string `json:"pairFingerprint"`
	}
	if err != nil || json.Unmarshal(out, &result) != nil {
		return failed
	}
	switch result.State {
	case "active", "inactive", "unstaged", "mismatch", "failed":
		return backhaulObservation{State: result.State, PairFingerprint: result.PairFingerprint}
	default:
		return failed
	}
}

func (c *Client) TickBackhaul(ctx context.Context) error {
	return c.reconcileBackhaul(ctx, applyBackhaul)
}

func (c *Client) reconcileBackhaul(ctx context.Context, apply func(context.Context, backhaulDesired) backhaulObservation) error {
	if !c.Config.ManageBackhaul {
		return nil
	}
	var tasks []backhaulDesired
	privateOnly := len(c.directHTTP) > 0
	if err := c.requestOnRoutes(ctx, http.MethodGet, "/backhaul", nil, &tasks, privateOnly); err != nil {
		return err
	}
	var failures []error
	for _, task := range tasks {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !UUID(task.ID) || task.Active == nil || task.Revision < 1 ||
			(task.Role != "listener" && task.Role != "dialer") || len(task.Mappings) > 32 ||
			task.Port < 1 || task.Port > 65535 {
			failures = append(failures, errors.New("invalid Backhaul desired state"))
			continue
		}
		step, cancel := context.WithTimeout(ctx, 35*time.Second)
		report := apply(step, task)
		report.Revision = task.Revision
		cancel()
		if err := c.requestOnRoutes(ctx, http.MethodPost, "/backhaul/"+task.ID+"/observation",
			report, nil, privateOnly); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}
