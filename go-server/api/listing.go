package api

import (
	"encoding/csv"
	"iter"
	"net/http"
	"slices"
	"strings"
)

func pageOf[T any](h *Handler, r *http.Request, items []T) PaginatedResponse {
	_, _, page, pageSize := h.parseQueryParams(r)
	start := min((page-1)*pageSize, len(items))
	end := min(start+pageSize, len(items))
	return PaginatedResponse{
		Total: len(items), Page: page, PageSize: pageSize, HasNext: end < len(items),
		Data: slices.Clip(items[start:end]),
	}
}

func wantsCSV(r *http.Request) bool {
	return r.URL.Query().Get("format") == "csv"
}

func writeCSV(w http.ResponseWriter, name string, columns []string, rows iter.Seq[[]string]) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.csv"`)
	writer := csv.NewWriter(w)
	if writer.Write(columns) != nil {
		return
	}
	for row := range rows {
		for i, cell := range row {
			// Spreadsheets run a cell that starts like this as a formula.
			if strings.HasPrefix(cell, "=") || strings.HasPrefix(cell, "+") || strings.HasPrefix(cell, "-") || strings.HasPrefix(cell, "@") {
				row[i] = "'" + cell
			}
		}
		if writer.Write(row) != nil {
			return
		}
	}
	writer.Flush()
}
