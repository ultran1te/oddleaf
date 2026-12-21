package ingestlog

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/ultran1te/oddleaf/collector/internal/model"
)

// DryRunLineResult summarizes what fields were observed, retained, missing, and
// excluded for a single access-log line WITHOUT echoing any sensitive values.
type DryRunLineResult struct {
	Adapter            string   `json:"adapter,omitempty"`
	DetectedFormat     string   `json:"detected_format,omitempty"`
	Emitted            bool     `json:"emitted"`
	SkippedStatic      bool     `json:"skipped_static,omitempty"`
	Malformed          bool     `json:"malformed,omitempty"`
	ErrorCategory      string   `json:"error_category,omitempty"`
	SourceFieldsSeen   []string `json:"source_fields_seen,omitempty"`
	RetainedFields     []string `json:"retained_fields,omitempty"`
	MissingFields      []string `json:"missing_fields,omitempty"`
	ExcludedCategories []string `json:"excluded_categories"`
	BytesBasis         string   `json:"bytes_basis,omitempty"`
	TimeBasis          string   `json:"time_basis,omitempty"`
	IPTrustBasis       string   `json:"ip_trust_basis,omitempty"`
}

// DryRunReport summarizes a dry-run inspection over an access-log stream without
// emitting raw telemetry payloads or echoing any sensitive values.
type DryRunReport struct {
	Adapter             string                      `json:"adapter,omitempty"`
	FormatUsed          string                      `json:"format_used"`
	LinesRead           int64                       `json:"lines_read"`
	EventsWouldEmit     int64                       `json:"events_would_emit"`
	StaticSkipped       int64                       `json:"static_skipped"`
	Malformed           int64                       `json:"malformed"`
	SourceFieldsSeen    []string                    `json:"source_fields_seen"`
	RetainedFields      []string                    `json:"retained_fields"`
	FieldStatusCounts   map[string]map[string]int64 `json:"field_status_counts,omitempty"`
	ExcludedCategories  []string                    `json:"excluded_categories"`
	BytesBases          []string                    `json:"bytes_bases,omitempty"`
	TimeBases           []string                    `json:"time_bases,omitempty"`
	IPTrustBases        []string                    `json:"ip_trust_bases,omitempty"`
	ErrorCategoryCounts map[string]int64            `json:"error_category_counts,omitempty"`
}

var defaultExcludedCategories = []string{
	"credentials",
	"raw_headers",
	"raw_query_values",
	"request_body",
	"response_body",
}

// DryRunLine inspects a single access-log line and reports source fields seen,
// retained canonical fields, and excluded categories without echoing any values.
func (c *Converter) DryRunLine(line string) DryRunLineResult {
	baseExcluded := append([]string(nil), defaultExcludedCategories...)
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return DryRunLineResult{
			ExcludedCategories: baseExcluded,
		}
	}

	rec, err := c.parseLine(trimmed)
	if err != nil {
		return DryRunLineResult{
			Malformed:          true,
			ErrorCategory:      err.Error(),
			ExcludedCategories: baseExcluded,
		}
	}

	excludedSet := make(map[string]struct{}, len(baseExcluded)+len(rec.ExcludedCategories))
	for _, cat := range baseExcluded {
		excludedSet[cat] = struct{}{}
	}
	for _, cat := range rec.ExcludedCategories {
		if cat != "" {
			excludedSet[cat] = struct{}{}
		}
	}

	srcFields := uniqueSorted(rec.SourceFieldsSeen)

	evt, skippedStatic := c.buildEvent(rec, trimmed)
	if skippedStatic {
		return DryRunLineResult{
			Adapter:            rec.Adapter,
			DetectedFormat:     rec.DetectedFormat,
			SkippedStatic:      true,
			SourceFieldsSeen:   srcFields,
			ExcludedCategories: mapKeysSorted(excludedSet),
		}
	}

	retained := retainedEventFieldNames(evt)
	var missing []string
	for k, reason := range evt.FieldAvailability {
		if reason == model.AvailExcluded {
			excludedSet[k] = struct{}{}
			continue
		}
		missing = append(missing, k+":"+reason)
	}
	sort.Strings(missing)

	return DryRunLineResult{
		Adapter:            evt.Adapter,
		DetectedFormat:     rec.DetectedFormat,
		Emitted:            true,
		SourceFieldsSeen:   srcFields,
		RetainedFields:     retained,
		MissingFields:      missing,
		ExcludedCategories: mapKeysSorted(excludedSet),
		BytesBasis:         evt.BytesBasis,
		TimeBasis:          evt.TimeBasis,
		IPTrustBasis:       evt.IPTrustBasis,
	}
}

// DryRunStream inspects a plain or gzipped access-log stream and returns an
// aggregated DryRunReport without emitting telemetry or echoing sensitive values.
func (c *Converter) DryRunStream(r io.Reader) (DryRunReport, error) {
	lineReader, closer, err := openPossiblyGzippedReader(r)
	if err != nil {
		return DryRunReport{}, err
	}
	if closer != nil {
		defer closer.Close()
	}

	report := DryRunReport{
		FormatUsed:        c.format,
		FieldStatusCounts: make(map[string]map[string]int64),
	}

	srcFieldSet := make(map[string]struct{}, 32)
	retainedSet := make(map[string]struct{}, 32)
	excludedSet := make(map[string]struct{}, 8)
	for _, cat := range defaultExcludedCategories {
		excludedSet[cat] = struct{}{}
	}
	bytesBases := make(map[string]struct{}, 4)
	timeBases := make(map[string]struct{}, 4)
	ipTrustBases := make(map[string]struct{}, 4)
	detectedCounts := make(map[string]int64, 4)
	adapterCounts := make(map[string]int64, 4)
	errCounts := make(map[string]int64)

	incFieldStatus := func(field, status string) {
		m, ok := report.FieldStatusCounts[field]
		if !ok {
			m = make(map[string]int64, 2)
			report.FieldStatusCounts[field] = m
		}
		m[status]++
	}

	for {
		line, readErr := lineReader.ReadString('\n')
		if len(line) > 0 {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				report.LinesRead++
				res := c.DryRunLine(trimmed)
				if res.Malformed {
					report.Malformed++
					if res.ErrorCategory != "" {
						errCounts[res.ErrorCategory]++
					}
				} else {
					if res.DetectedFormat != "" {
						detectedCounts[res.DetectedFormat]++
					}
					if res.Adapter != "" {
						adapterCounts[res.Adapter]++
					}
					for _, sf := range res.SourceFieldsSeen {
						srcFieldSet[sf] = struct{}{}
					}
					for _, ex := range res.ExcludedCategories {
						excludedSet[ex] = struct{}{}
					}
					if res.SkippedStatic {
						report.StaticSkipped++
					} else if res.Emitted {
						report.EventsWouldEmit++
						for _, rf := range res.RetainedFields {
							retainedSet[rf] = struct{}{}
							incFieldStatus(rf, "available")
						}
						for _, mf := range res.MissingFields {
							field, reason, ok := strings.Cut(mf, ":")
							if ok {
								incFieldStatus(field, reason)
							}
						}
						if res.BytesBasis != "" {
							bytesBases[res.BytesBasis] = struct{}{}
						}
						if res.TimeBasis != "" {
							timeBases[res.TimeBasis] = struct{}{}
						}
						if res.IPTrustBasis != "" {
							ipTrustBases[res.IPTrustBasis] = struct{}{}
						}
					}
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return report, errors.New("failed to read input log")
		}
	}

	if c.format == FormatAuto && len(detectedCounts) > 0 {
		report.FormatUsed = dominantKey(detectedCounts)
	}
	if len(adapterCounts) > 0 {
		report.Adapter = dominantKey(adapterCounts)
	}
	report.SourceFieldsSeen = mapKeysSorted(srcFieldSet)
	report.RetainedFields = mapKeysSorted(retainedSet)
	report.ExcludedCategories = mapKeysSorted(excludedSet)
	report.BytesBases = mapKeysSorted(bytesBases)
	report.TimeBases = mapKeysSorted(timeBases)
	report.IPTrustBases = mapKeysSorted(ipTrustBases)
	if len(errCounts) > 0 {
		report.ErrorCategoryCounts = errCounts
	}
	if len(report.FieldStatusCounts) == 0 {
		report.FieldStatusCounts = nil
	}
	return report, nil
}

// RunDryRunFiles inspects inputPath (or stdin) and writes a JSON DryRunReport to
// outputPath (or stdout) without emitting telemetry events or echoing secrets.
func RunDryRunFiles(inputPath, outputPath string, cfg Config) (DryRunReport, error) {
	conv, err := NewConverter(cfg)
	if err != nil {
		return DryRunReport{}, err
	}

	var in io.Reader = os.Stdin
	if inputPath != "" && inputPath != "-" {
		f, err := os.Open(inputPath)
		if err != nil {
			return DryRunReport{}, fmt.Errorf("open input %q: %w", inputPath, err)
		}
		defer f.Close()
		in = f
	}

	report, err := conv.DryRunStream(in)
	if err != nil {
		return report, err
	}

	var out io.Writer = os.Stdout
	var outFile *os.File
	if outputPath != "" && outputPath != "-" {
		f, err := os.Create(outputPath)
		if err != nil {
			return report, fmt.Errorf("create output %q: %w", outputPath, err)
		}
		outFile = f
		defer outFile.Close()
		out = outFile
	}

	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return report, fmt.Errorf("encode dry-run report: %w", err)
	}
	if outFile != nil {
		if err := outFile.Sync(); err != nil {
			return report, fmt.Errorf("sync output: %w", err)
		}
	}
	return report, nil
}

func retainedEventFieldNames(evt model.TelemetryEvent) []string {
	fields := []string{
		"schema_version", "event_id", "timestamp_ms", "service", "actor_id", "actor_type",
		"client_ip", "method", "route_template", "raw_path_depth", "status_code",
		"req_bytes", "resp_bytes", "adapter", "source_id", "mapping_version",
		"source_coord", "time_basis", "observed_at_ms", "bytes_basis", "ip_trust_basis",
	}
	if evt.ASN != nil {
		fields = append(fields, "asn")
	}
	if evt.UserAgent != "" {
		fields = append(fields, "user_agent")
	}
	if evt.TLSFingerprint != "" {
		fields = append(fields, "tls_fingerprint")
	}
	if evt.HeaderFingerprint != "" {
		fields = append(fields, "header_fingerprint", "header_fingerprint_basis")
	}
	if len(evt.QueryKeys) > 0 {
		fields = append(fields, "query_keys")
	}
	if len(evt.ExtractedIDs) > 0 {
		fields = append(fields, "extracted_ids")
	}
	if evt.RequestedPageSize != nil {
		fields = append(fields, "requested_page_size")
	}
	if evt.JWTSubHash != nil {
		fields = append(fields, "jwt_sub_hash")
	}
	if evt.JWTRole != nil {
		fields = append(fields, "jwt_role")
	}
	if evt.JWTOrgHash != nil {
		fields = append(fields, "jwt_org_hash")
	}
	if evt.JWTIatMs != nil {
		fields = append(fields, "jwt_iat_ms")
	}
	if evt.IdentityEvidence != nil {
		fields = append(fields, "identity_evidence")
	}
	if evt.DurationMs != nil {
		fields = append(fields, "duration_ms")
	}
	if evt.FirstDownstreamByteMs != nil {
		fields = append(fields, "first_downstream_byte_ms")
	}
	if evt.UpstreamConnectMs != nil {
		fields = append(fields, "upstream_connect_ms")
	}
	if evt.OriginStatus != nil {
		fields = append(fields, "origin_status")
	}
	if evt.ReqHeadersBytes != nil {
		fields = append(fields, "req_headers_bytes")
	}
	if evt.ReqBodyBytes != nil {
		fields = append(fields, "req_body_bytes")
	}
	if evt.RespHeadersBytes != nil {
		fields = append(fields, "resp_headers_bytes")
	}
	if evt.RespBodyBytes != nil {
		fields = append(fields, "resp_body_bytes")
	}
	if evt.Protocol != "" {
		fields = append(fields, "protocol")
	}
	if evt.TLSVersion != "" {
		fields = append(fields, "tls_version")
	}
	if evt.ResponseFlags != "" {
		fields = append(fields, "response_flags")
	}
	if evt.RetryCount != nil {
		fields = append(fields, "retry_count")
	}
	if evt.PeerIP != "" {
		fields = append(fields, "peer_ip")
	}
	sort.Strings(fields)
	return fields
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(in))
	for _, s := range in {
		if s != "" {
			set[s] = struct{}{}
		}
	}
	return mapKeysSorted(set)
}

func mapKeysSorted(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
