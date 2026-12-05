package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/B-A-M-N/ocliv/internal/secfile"
)

type managedFileState struct {
	data   []byte
	mode   os.FileMode
	exists bool
}

func readManagedFile(path string) (managedFileState, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return managedFileState{}, nil
	}
	if err != nil {
		return managedFileState{}, err
	}
	if !info.Mode().IsRegular() {
		return managedFileState{}, fmt.Errorf("refusing nonregular managed file %s", path)
	}
	policy := secfile.OwnerOnlyPolicy(128 * 1024)
	if filepath.Ext(path) != ".env" {
		policy.AllowedMode = 0o644
	}
	policy.RejectHardLinks = true
	policy.VerifyParentDir = true
	data, err := secfile.ReadProtectedFileWithPolicy(path, policy)
	return managedFileState{data: data, mode: info.Mode().Perm(), exists: true}, err
}

func (s managedFileState) same(other managedFileState) bool {
	return s.exists == other.exists && s.mode == other.mode && bytes.Equal(s.data, other.data)
}

type managedFileEdit struct {
	path   string
	before managedFileState
	after  managedFileState
}

type managedFileTransaction struct {
	edits   []managedFileEdit
	written []managedFileEdit
}

func (t *managedFileTransaction) add(path, content string, preserveFile bool) error {
	state, err := readManagedFile(path)
	if err != nil {
		return err
	}
	if preserveFile && state.exists {
		return nil
	}
	t.edits = append(t.edits, managedFileEdit{
		path: path, before: state,
		after: managedFileState{data: []byte(content), mode: 0o600, exists: true},
	})
	return nil
}

func (t *managedFileTransaction) apply() error {
	for _, edit := range t.edits {
		current, err := readManagedFile(edit.path)
		if err != nil {
			return err
		}
		if !current.same(edit.before) {
			return fmt.Errorf("managed file changed during preparation: %s", edit.path)
		}
		if current.same(edit.after) {
			continue
		}
		if err := secfile.WriteAtomic(edit.path, edit.after.data, edit.after.mode); err != nil {
			var uncertain *secfile.DurabilityError
			if errors.As(err, &uncertain) {
				t.written = append(t.written, edit)
			}
			return err
		}
		t.written = append(t.written, edit)
	}
	return nil
}

func (t *managedFileTransaction) rollback() error {
	var problems error
	for i := len(t.written) - 1; i >= 0; i-- {
		edit := t.written[i]
		current, err := readManagedFile(edit.path)
		if err != nil {
			problems = errors.Join(problems, err)
			continue
		}
		if !current.same(edit.after) {
			problems = errors.Join(problems, fmt.Errorf("refusing to roll back externally changed file %s", edit.path))
			continue
		}
		if edit.before.exists {
			err = secfile.WriteAtomic(edit.path, edit.before.data, edit.before.mode)
		} else {
			err = os.Remove(edit.path)
		}
		problems = errors.Join(problems, err)
	}
	return problems
}
