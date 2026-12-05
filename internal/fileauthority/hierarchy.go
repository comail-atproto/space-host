package fileauthority

import "slices"

func directoryParents(state State, id string) ([]string, bool) {
	if len(state.Heads[id]) == 0 {
		return nil, false
	}
	var parents []string
	for _, file := range state.Files[id] {
		if !slices.Contains(state.Heads[id], file.RevisionID) {
			continue
		}
		if file.MIMEType != DirectoryMIMEType {
			return nil, false
		}
		parents = append(parents, file.ParentID)
	}
	return parents, len(parents) == len(state.Heads[id])
}

func validFileParent(state State, fileID, parentID string) bool {
	visited := map[string]uint8{fileID: 1}
	var visit func(string) bool
	visit = func(id string) bool {
		if id == "" || visited[id] == 2 {
			return true
		}
		if visited[id] == 1 {
			return false
		}
		parents, ok := directoryParents(state, id)
		if !ok {
			return false
		}
		visited[id] = 1
		for _, parent := range parents {
			if !visit(parent) {
				return false
			}
		}
		visited[id] = 2
		return true
	}
	return visit(parentID)
}

func validHierarchy(state State) bool {
	edges := make(map[string][]string, len(state.Files))
	for id, history := range state.Files {
		folder := history[0].MIMEType == DirectoryMIMEType
		for _, file := range history {
			if (file.MIMEType == DirectoryMIMEType) != folder {
				return false
			}
			if !slices.Contains(state.Heads[id], file.RevisionID) {
				continue
			}
			if file.ParentID != "" {
				if _, ok := directoryParents(state, file.ParentID); !ok {
					return false
				}
				edges[id] = append(edges[id], file.ParentID)
			}
		}
	}
	visited := make(map[string]uint8, len(state.Files))
	var visit func(string) bool
	visit = func(id string) bool {
		if visited[id] == 2 {
			return true
		}
		if visited[id] == 1 {
			return false
		}
		visited[id] = 1
		for _, parent := range edges[id] {
			if !visit(parent) {
				return false
			}
		}
		visited[id] = 2
		return true
	}
	for id := range state.Files {
		if !visit(id) {
			return false
		}
	}
	return true
}
