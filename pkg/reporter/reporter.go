package reporter

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/example/elfixer/pkg/analyzer"
)

// Report contains the full analysis report
type Report struct {
	// Metadata
	Version   string    `json:"version"`
	Generated time.Time `json:"generated"`
	Tool      string    `json:"tool"`

	// File info
	FilePath string `json:"file_path"`
	FileSize int64  `json:"file_size"`
	FileMD5  string `json:"file_md5,omitempty"`
	FileSHA1 string `json:"file_sha1,omitempty"`

	// Analysis results
	Analysis *analyzer.AnalysisResult `json:"analysis"`

	// Confidence score
	OverallConfidence int    `json:"overall_confidence"`
	RiskAssessment    string `json:"risk_assessment"`
}

// ReportOptions contains options for report generation
type ReportOptions struct {
	IncludeHashes bool
	Verbose       bool
}

// Reporter generates analysis reports
type Reporter struct {
	result *analyzer.AnalysisResult
	opts   *ReportOptions
}

// NewReporter creates a new Reporter
func NewReporter(result *analyzer.AnalysisResult, opts *ReportOptions) *Reporter {
	if opts == nil {
		opts = &ReportOptions{}
	}
	return &Reporter{
		result: result,
		opts:   opts,
	}
}

// GenerateReport creates a Report struct
func (r *Reporter) GenerateReport() *Report {
	report := &Report{
		Version:   "1.0",
		Generated: time.Now(),
		Tool:      "ELFixer",
		FilePath:  r.result.FilePath,
		FileSize:  r.result.FileSize,
		Analysis:  r.result,
	}

	// Calculate overall confidence and risk
	report.OverallConfidence = r.calculateConfidence()
	report.RiskAssessment = r.assessRisk()

	return report
}

// calculateConfidence calculates overall analysis confidence
func (r *Reporter) calculateConfidence() int {
	confidence := 100

	// Reduce confidence if sections are missing
	// (can't get all info from stripped binaries)

	// Packer detection affects confidence
	if r.result.Packer.Detected {
		if r.result.Packer.Confidence < 50 {
			confidence -= 20
		}
	}

	// Anti-debug detection adds confidence
	if r.result.AntiDebug.Detected {
		confidence += 5
	}

	if confidence > 100 {
		confidence = 100
	}
	if confidence < 0 {
		confidence = 0
	}

	return confidence
}

// assessRisk determines overall risk level
func (r *Reporter) assessRisk() string {
	riskScore := 0

	// Packer = potential evasion
	if r.result.Packer.Detected {
		riskScore += 30
	}

	// Anti-debug = suspicious
	if r.result.AntiDebug.Detected {
		switch r.result.AntiDebug.RiskLevel {
		case "High":
			riskScore += 40
		case "Medium":
			riskScore += 25
		case "Low":
			riskScore += 10
		}
	}

	// Injection detection code = analyzing environment
	if r.result.Injection.FridaDetected || r.result.Injection.XposedDetected {
		riskScore += 20
	}

	// String encryption = hiding something
	if r.result.StringEncryption.Detected {
		riskScore += 15
	}

	// Security features reduce risk
	if r.result.Security.RELRO == "Full" {
		riskScore -= 5
	}
	if r.result.Security.StackCanary {
		riskScore -= 5
	}
	if r.result.Security.NX {
		riskScore -= 5
	}

	if riskScore >= 70 {
		return "High"
	} else if riskScore >= 40 {
		return "Medium"
	} else if riskScore >= 20 {
		return "Low"
	}
	return "Minimal"
}

// ToJSON converts the report to JSON
func (r *Reporter) ToJSON() ([]byte, error) {
	report := r.GenerateReport()
	return json.MarshalIndent(report, "", "  ")
}

// ToJSONFile writes the report to a JSON file
func (r *Reporter) ToJSONFile(path string) error {
	data, err := r.ToJSON()
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// ToMarkdown converts the report to Markdown
func (r *Reporter) ToMarkdown() string {
	report := r.GenerateReport()
	var sb strings.Builder

	sb.WriteString("# ELF Analysis Report\n\n")
	sb.WriteString(fmt.Sprintf("**Generated:** %s\n\n", report.Generated.Format(time.RFC3339)))
	sb.WriteString(fmt.Sprintf("**Tool:** %s v%s\n\n", report.Tool, report.Version))

	// File Info
	sb.WriteString("## File Information\n\n")
	sb.WriteString(fmt.Sprintf("| Property | Value |\n"))
	sb.WriteString(fmt.Sprintf("|----------|-------|\n"))
	sb.WriteString(fmt.Sprintf("| Path | `%s` |\n", report.FilePath))
	sb.WriteString(fmt.Sprintf("| Size | %d bytes |\n", report.FileSize))
	sb.WriteString(fmt.Sprintf("| Type | %s |\n", r.result.Type))
	sb.WriteString(fmt.Sprintf("| Architecture | %s |\n", r.result.Machine))
	if r.result.Is64Bit {
		sb.WriteString("| Class | 64-bit |\n")
	} else {
		sb.WriteString("| Class | 32-bit |\n")
	}
	sb.WriteString("\n")

	// Risk Assessment
	sb.WriteString("## Risk Assessment\n\n")
	riskEmoji := "🟢"
	switch report.RiskAssessment {
	case "High":
		riskEmoji = "🔴"
	case "Medium":
		riskEmoji = "🟠"
	case "Low":
		riskEmoji = "🟡"
	}
	sb.WriteString(fmt.Sprintf("**Overall Risk:** %s %s\n\n", riskEmoji, report.RiskAssessment))
	sb.WriteString(fmt.Sprintf("**Analysis Confidence:** %d%%\n\n", report.OverallConfidence))

	// Security Features
	sb.WriteString("## Security Features\n\n")
	sb.WriteString("| Feature | Status |\n")
	sb.WriteString("|---------|--------|\n")
	sb.WriteString(fmt.Sprintf("| RELRO | %s |\n", r.result.Security.RELRO))
	sb.WriteString(fmt.Sprintf("| Stack Canary | %s |\n", boolToStatus(r.result.Security.StackCanary)))
	sb.WriteString(fmt.Sprintf("| NX | %s |\n", boolToStatus(r.result.Security.NX)))
	sb.WriteString(fmt.Sprintf("| PIE | %s |\n", boolToStatus(r.result.Security.PIE)))
	sb.WriteString(fmt.Sprintf("| Fortify | %s |\n", boolToStatus(r.result.Security.Fortify)))
	sb.WriteString("\n")

	// Packer Detection
	if r.result.Packer.Detected {
		sb.WriteString("## Packer Detection\n\n")
		sb.WriteString(fmt.Sprintf("**Detected:** %s\n\n", r.result.Packer.PackerName))
		sb.WriteString(fmt.Sprintf("**Type:** %s\n\n", r.result.Packer.PackerType))
		sb.WriteString(fmt.Sprintf("**Confidence:** %d%%\n\n", r.result.Packer.Confidence))
		if r.result.Packer.Description != "" {
			sb.WriteString(fmt.Sprintf("**Description:** %s\n\n", r.result.Packer.Description))
		}
		if len(r.result.Packer.Signatures) > 0 {
			sb.WriteString("**Signatures:**\n")
			for _, sig := range r.result.Packer.Signatures {
				sb.WriteString(fmt.Sprintf("- %s\n", sig))
			}
			sb.WriteString("\n")
		}
	}

	// JNI Analysis
	if r.result.JNI.HasJNIOnLoad || len(r.result.JNI.ExportedFunctions) > 0 {
		sb.WriteString("## JNI Analysis\n\n")
		if r.result.JNI.HasJNIOnLoad {
			sb.WriteString(fmt.Sprintf("**JNI_OnLoad:** `0x%x`\n\n", r.result.JNI.JNIOnLoadAddr))
		}
		if r.result.JNI.HasJNIOnUnload {
			sb.WriteString(fmt.Sprintf("**JNI_OnUnload:** `0x%x`\n\n", r.result.JNI.JNIOnUnloadAddr))
		}
		if len(r.result.JNI.ExportedFunctions) > 0 {
			sb.WriteString("**Exported JNI Functions:**\n\n")
			sb.WriteString("| Function | Address |\n")
			sb.WriteString("|----------|--------|\n")
			for _, fn := range r.result.JNI.ExportedFunctions {
				sb.WriteString(fmt.Sprintf("| `%s` | `0x%x` |\n", fn.Name, fn.Address))
			}
			sb.WriteString("\n")
		}
	}

	// Anti-Debug Detection
	if r.result.AntiDebug.Detected {
		sb.WriteString("## Anti-Debug Detection\n\n")
		sb.WriteString(fmt.Sprintf("**Risk Level:** %s\n\n", r.result.AntiDebug.RiskLevel))
		sb.WriteString(fmt.Sprintf("**Techniques Detected:** %d\n\n", len(r.result.AntiDebug.Techniques)))
		if len(r.result.AntiDebug.Techniques) > 0 {
			sb.WriteString("| Technique | Type | Address | Confidence |\n")
			sb.WriteString("|-----------|------|---------|------------|\n")
			for _, tech := range r.result.AntiDebug.Techniques {
				sb.WriteString(fmt.Sprintf("| %s | %s | `0x%x` | %d%% |\n",
					tech.Name, tech.Type, tech.Address, tech.Confidence))
			}
			sb.WriteString("\n")
		}
	}

	// Injection Detection
	if r.result.Injection.FridaDetected || r.result.Injection.XposedDetected || len(r.result.Injection.Anomalies) > 0 {
		sb.WriteString("## Injection Detection\n\n")
		if r.result.Injection.FridaDetected {
			sb.WriteString("- ⚠️ **Frida detection code found**\n")
		}
		if r.result.Injection.XposedDetected {
			sb.WriteString("- ⚠️ **Xposed detection code found**\n")
		}
		if len(r.result.Injection.Anomalies) > 0 {
			sb.WriteString("\n**Anomalies:**\n")
			for _, anomaly := range r.result.Injection.Anomalies {
				sb.WriteString(fmt.Sprintf("- %s: %s\n", anomaly.Type, anomaly.Description))
			}
		}
		sb.WriteString("\n")
	}

	// String Encryption
	if r.result.StringEncryption.Detected {
		sb.WriteString("## String Encryption\n\n")
		sb.WriteString(fmt.Sprintf("**High Entropy Data:** %s\n\n", boolToYesNo(r.result.StringEncryption.HighEntropyROData)))
		sb.WriteString(fmt.Sprintf("**Entropy Score:** %.2f\n\n", r.result.StringEncryption.EntropyScore))
		if len(r.result.StringEncryption.SuspiciousBlocks) > 0 {
			sb.WriteString(fmt.Sprintf("**Suspicious Blocks:** %d\n\n", len(r.result.StringEncryption.SuspiciousBlocks)))
		}
	}

	// GOT/PLT Analysis
	if r.result.GOTPLT.GOTAddress != 0 {
		sb.WriteString("## GOT/PLT Analysis\n\n")
		sb.WriteString(fmt.Sprintf("| Property | Value |\n"))
		sb.WriteString(fmt.Sprintf("|----------|-------|\n"))
		sb.WriteString(fmt.Sprintf("| GOT Address | `0x%x` |\n", r.result.GOTPLT.GOTAddress))
		sb.WriteString(fmt.Sprintf("| GOT Size | `0x%x` |\n", r.result.GOTPLT.GOTSize))
		sb.WriteString(fmt.Sprintf("| PLT Address | `0x%x` |\n", r.result.GOTPLT.PLTAddress))
		sb.WriteString(fmt.Sprintf("| Resolved Entries | %d |\n", r.result.GOTPLT.ResolvedEntries))
		sb.WriteString(fmt.Sprintf("| Unresolved Entries | %d |\n", r.result.GOTPLT.UnresolvedCount))
		if len(r.result.GOTPLT.AnomalousGOT) > 0 {
			sb.WriteString(fmt.Sprintf("| **Anomalies** | **%d** |\n", len(r.result.GOTPLT.AnomalousGOT)))
		}
		sb.WriteString("\n")
	}

	// Warnings
	if len(r.result.Warnings) > 0 {
		sb.WriteString("## Warnings\n\n")
		for _, warn := range r.result.Warnings {
			sb.WriteString(fmt.Sprintf("- ⚠️ %s\n", warn))
		}
		sb.WriteString("\n")
	}

	// Notes
	if len(r.result.Notes) > 0 {
		sb.WriteString("## Notes\n\n")
		for _, note := range r.result.Notes {
			sb.WriteString(fmt.Sprintf("- %s\n", note))
		}
		sb.WriteString("\n")
	}

	sb.WriteString("---\n")
	sb.WriteString("*Generated by ELFixer*\n")

	return sb.String()
}

// ToMarkdownFile writes the report to a Markdown file
func (r *Reporter) ToMarkdownFile(path string) error {
	data := r.ToMarkdown()
	return os.WriteFile(path, []byte(data), 0644)
}

// Helper functions

func boolToStatus(b bool) string {
	if b {
		return "✅ Enabled"
	}
	return "❌ Disabled"
}

func boolToYesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}
