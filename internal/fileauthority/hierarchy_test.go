package fileauthority

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestPrivateFileHierarchyAndEmptyFilesRecoverFromSource(t *testing.T) {
	store := newMemoryStore()
	a, err := New(testTarget(t), store, Limits{Enabled: true, HierarchyWrites: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	folderID := StableFileID(testActor, "folder")
	folder, err := a.Put(ctx, PutRequest{FileID: folderID, OperationID: StableOperationID(folderID, "create"), Name: "Documents", MIMEType: DirectoryMIMEType, Bytes: []byte{}})
	if err != nil {
		t.Fatal(err)
	}
	fileID := StableFileID(testActor, "empty-file")
	request := PutRequest{FileID: fileID, OperationID: StableOperationID(fileID, "create"), Name: "empty.txt", MIMEType: "text/plain", Bytes: []byte{}, ParentID: folderID}
	file, err := a.Put(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Put(ctx, request); err != nil {
		t.Fatalf("empty file retry: %v", err)
	}
	restarted, err := New(testTarget(t), store, Limits{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	state, err := restarted.Recover(ctx)
	if err != nil || state.Files[fileID][0].ParentID != folderID {
		t.Fatalf("hierarchy recovery: %v", err)
	}
	if _, data, err := restarted.Download(ctx, fileID, file.RevisionID); err != nil || !bytes.Equal(data, []byte{}) {
		t.Fatalf("empty download: %v", err)
	}
	if err := a.Tombstone(ctx, TombstoneRequest{FileID: folderID, OperationID: StableOperationID(folderID, "delete"), ExpectedHeads: []string{folder.RevisionID}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("deleted nonempty folder: %v", err)
	}
	request.OperationID = StableOperationID(fileID, "move")
	request.Parents = []string{file.RevisionID}
	request.ParentID = ""
	if _, err := a.Put(ctx, request); err != nil {
		t.Fatal(err)
	}
	if err := a.Tombstone(ctx, TombstoneRequest{FileID: folderID, OperationID: StableOperationID(folderID, "delete"), ExpectedHeads: []string{folder.RevisionID}}); err != nil {
		t.Fatal(err)
	}
	if state, err := restarted.Recover(ctx); err != nil || !state.Tombstoned[folderID] || len(state.Files[fileID]) != 2 {
		t.Fatalf("move/delete recovery: %v", err)
	}
}

func TestMoveTouchesNoContent(t *testing.T) {
	store := newMemoryStore()
	a, err := New(testTarget(t), store, Limits{Enabled: true, HierarchyWrites: true})
	if err != nil {
		t.Fatal(err)
	}
	put := func(request PutRequest) File {
		t.Helper()
		request.OperationID = StableOperationID(request.FileID, request.Name+request.ParentID)
		file, err := a.Put(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	trash := put(PutRequest{FileID: StableFileID(testActor, "trash"), Name: "Trash", MIMEType: DirectoryMIMEType})
	file := put(PutRequest{FileID: StableFileID(testActor, "file"), Name: "a.bin", MIMEType: "text/plain", Bytes: []byte("content")})
	folder := put(PutRequest{FileID: StableFileID(testActor, "folder"), Name: "Folder", MIMEType: DirectoryMIMEType})
	a.store = noContent{store}
	for _, item := range []File{file, folder} {
		moved := put(PutRequest{FileID: item.FileID, Name: item.Name, MIMEType: item.MIMEType, SameContent: true, Parents: []string{item.RevisionID}, ParentID: trash.FileID})
		if moved.ParentID != trash.FileID || moved.Blob != item.Blob {
			t.Fatal(moved)
		}
	}
	a.store = store
	if _, data, err := a.Download(t.Context(), file.FileID, revisionID(file.FileID, StableOperationID(file.FileID, "a.bin"+trash.FileID))); err != nil || string(data) != "content" {
		t.Fatal(string(data), err)
	}
}

// noContent fails when a move writes or reads content.
type noContent struct{ PrivateByteStore }

func (noContent) WritePrivate(context.Context, Target, []byte, string, int64) (Blob, error) {
	return Blob{}, errors.New("content was written")
}

func (noContent) ReadPrivate(context.Context, Target, string, int64) ([]byte, error) {
	return nil, errors.New("content was read")
}

func TestPrivateFileHierarchyRejectsCyclesMissingParentsAndKindChangesBeforeWriting(t *testing.T) {
	store := newMemoryStore()
	a, err := New(testTarget(t), store, Limits{Enabled: true, HierarchyWrites: true})
	if err != nil {
		t.Fatal(err)
	}
	rootID := StableFileID(testActor, "root")
	root, err := a.Put(t.Context(), PutRequest{FileID: rootID, OperationID: StableOperationID(rootID, "create"), Name: "Root", MIMEType: DirectoryMIMEType})
	if err != nil {
		t.Fatal(err)
	}
	childID := StableFileID(testActor, "child")
	child, err := a.Put(t.Context(), PutRequest{FileID: childID, OperationID: StableOperationID(childID, "create"), Name: "Child", MIMEType: DirectoryMIMEType, ParentID: rootID})
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"cycle", "self", "missing", "kind", "directory-bytes"} {
		t.Run(scenario, func(t *testing.T) {
			request := PutRequest{FileID: rootID, OperationID: StableOperationID(rootID, scenario), Name: root.Name, MIMEType: root.MIMEType, Parents: []string{root.RevisionID}}
			switch scenario {
			case "cycle":
				request.ParentID = child.FileID
			case "self":
				request.ParentID = rootID
			case "missing":
				request.ParentID = StableFileID(testActor, "missing")
			case "kind":
				request.MIMEType = "text/plain"
			case "directory-bytes":
				request.Bytes = []byte("not a directory")
			}
			writes := len(store.writeOrder)
			if _, err := a.Put(t.Context(), request); err == nil {
				t.Fatalf("accepted %s", scenario)
			}
			if len(store.writeOrder) != writes {
				t.Fatal("invalid hierarchy wrote private bytes")
			}
		})
	}
	previous, err := New(testTarget(t), store, Limits{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := previous.Put(t.Context(), PutRequest{FileID: StableFileID(testActor, "disabled-folder"), OperationID: StableOperationID(rootID, "disabled"), Name: "Off", MIMEType: DirectoryMIMEType}); err == nil {
		t.Fatal("hierarchy writers enabled by default")
	}
}

func TestPrivateFileSiblingNamesAreUniqueWithinEachDirectory(t *testing.T) {
	store := newMemoryStore()
	a, err := New(testTarget(t), store, Limits{Enabled: true, HierarchyWrites: true})
	if err != nil {
		t.Fatal(err)
	}
	put := func(key, name, parent string) (File, error) {
		id := StableFileID(testActor, key)
		return a.Put(t.Context(), PutRequest{FileID: id, OperationID: StableOperationID(id, "create"), Name: name, MIMEType: DirectoryMIMEType, ParentID: parent})
	}
	root, err := put("root", "Documents", "")
	if err != nil {
		t.Fatal(err)
	}
	before := len(store.writeOrder)
	if _, err := put("duplicate", "Documents", ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate name accepted: %v", err)
	}
	if len(store.writeOrder) != before {
		t.Fatal("duplicate name wrote bytes")
	}
	if _, err := put("nested", "Documents", root.FileID); err != nil {
		t.Fatalf("same name in separate directory: %v", err)
	}
}
