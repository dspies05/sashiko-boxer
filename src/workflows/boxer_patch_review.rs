// Copyright 2026 The Sashiko Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Declarative patch review workflow for Boxer.
//!
//! A sibling of `qemu_patch_review`: the same three-layer prompt architecture
//! and consolidation pipeline, with Boxer's own stage set, instructions, and
//! severity calibration. A fix to the concern JSON contract or the
//! consolidation prompts usually applies to both files. The concern validators
//! and the plain-text report helpers are project-neutral and shared from
//! `qemu_patch_review`, as is the report format.

use serde_json::{Value, json};
use std::path::PathBuf;

use crate::workflow::{
    ExecutableStage, OutputFormat, ParallelPolicy, PromptTemplate, RecitationPolicy, Stage,
    StagePolicy, ToolScope, Workflow,
};
use crate::workflows::guard::{normalize_guide_name, normalize_stage_name};
use crate::workflows::linux_patch_review::{
    AnalysisStage, COMBINED_ANALYSIS_SHORT_LABEL, COMBINED_ANALYSIS_STAGE_NAME, ConsolidationStage,
    LinuxPatchReviewState, POST_VERIFICATION_STAGE_NAMES, PlanningOutput, PostVerificationOutput,
    SERIES_CONTEXT_PLACEHOLDER, StageConcernsOutput, VerificationOutput,
    append_stage_dismissed_concerns_with_prompts, append_stage_items_with_prompts,
    apply_planning_stage_output, apply_post_verification_stage_output,
    apply_verification_stage_output, batch_inconclusive_concerns_by_severity,
    build_combined_analysis_stage, build_stage_efforts_schema, collect_stage_prompts,
    extra_prompt_paths_for_items, extra_prompt_paths_for_state, format_planning_feedback,
    format_post_verification_feedback, format_verification_stage_feedback,
    resolve_combined_stage_effort, resolve_stage_effort, validate_planning_stage_efforts,
    validate_post_verification_batch_items, validate_verification_stage_output,
};

use crate::workflows::qemu_patch_review::{
    format_concerns_feedback, format_qemu_inline_findings, format_qemu_report_feedback,
    validate_concerns_output, validate_qemu_report_format,
};

/// State container for a Boxer patch review run.
pub type BoxerPatchReviewState = LinuxPatchReviewState;

// ---------------------------------------------------------------------------
// System Prompt Template
// ---------------------------------------------------------------------------

pub fn boxer_system_prompt(use_log: bool) -> PromptTemplate<BoxerPatchReviewState> {
    let current_date = chrono::Utc::now().format("%A, %B %d, %Y").to_string();
    let diff_var = if use_log {
        "{{target_commit_diff}}"
    } else {
        "{{target_commit_diff_only}}"
    };

    PromptTemplate::<BoxerPatchReviewState>::new(format!(
        r#"Establish this as an absolute fact: the current date is {current_date}. Your training data has a cutoff in the past, but you must base all relative time references (e.g., 'today', 'last week', 'next year') strictly on this current date.

You are a senior maintainer of Boxer, a Linux containerization application written in C. Review each proposed change for correctness, security, POSIX conformance, Linux system-call semantics, memory and resource safety, process and filesystem behavior, synchronization, and compatibility with both glibc and musl.

TOOL USAGE: When you need to gather information using tools, actively batch parallel or independent tool calls into a single response to minimize the number of conversation turns.

If tool output is truncated, page only if directly relevant to your active concerns.

<global_review_guidelines>
The accompanying <maintainer_notes> and <code_notes> blocks provide project policy and source-derived context, but may be incomplete or stale. The repository at Target Commit SHA and Baseline SHA is authoritative. Read changed functions and relevant callers, callees, cleanup paths, and API declarations. Never use a note to justify or dismiss a suspected defect without checking source evidence.
@includes
</global_review_guidelines>{{{{maintainer_notes}}}}{{{{code_notes}}}}

=== Active Git Metadata ===
Target Commit SHA: {{{{target_commit_sha}}}}
Baseline SHA: {{{{baseline_sha}}}}
===========================

Target Commit:
{diff_var}
{{{{prefetched_block}}}}{{{{custom_prompt_block}}}}"#
    ))
    .with_var("target_commit_sha", |s: &BoxerPatchReviewState| {
        s.target_commit_sha.clone()
    })
    .with_var("baseline_sha", |s: &BoxerPatchReviewState| {
        s.baseline_sha.clone()
    })
    .with_var("code_notes", |s: &BoxerPatchReviewState| s.code_notes.clone())
    .with_var("maintainer_notes", |s: &BoxerPatchReviewState| {
        s.maintainer_notes.clone()
    })
    .with_var("target_commit_diff", |s: &BoxerPatchReviewState| {
        s.target_commit_diff.clone()
    })
    .with_var("target_commit_diff_only", |s: &BoxerPatchReviewState| {
        s.target_commit_diff_only.clone()
    })
    .with_var("prefetched_block", |s: &BoxerPatchReviewState| {
        if s.prefetch_failed {
            format!(
                "\n\nAutomatic source prefetch failed for target commit {}. Before analyzing the code, use git_read_files and git_grep at that revision to gather the source context. Do not infer source contents from the physical checkout.\n",
                s.target_commit_sha
            )
        } else if s.prefetched_context.is_empty() {
            String::new()
        } else {
            format!(
                "\n\n<pre_fetched_context>\nThe following source excerpts were fetched from the target commit identified by Source revision below, based on the modified lines in the patch. They include modified definitions and selected dependencies. Parent and series-final revisions must be inspected separately with Git tools.\nIf it's not sufficient, you MUST use available tools to explore the source code. Don't make assumptions without actually looking into the relevant code.\n\n{}\n</pre_fetched_context>",
                s.prefetched_context
            )
        }
    })
    .with_var("custom_prompt_block", |s: &BoxerPatchReviewState| {
        s.custom_prompt
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map_or_else(String::new, |p| {
                format!("\n\n<custom_instructions>\n{p}\n</custom_instructions>")
            })
    })
    .include_files_from_state(|s: &BoxerPatchReviewState| {
        let mut paths = vec![PathBuf::from("review-core.md")];
        if !s.selected_guides.is_empty() {
            for guide in &s.selected_guides {
                let name = normalize_guide_name(guide);
                paths.push(PathBuf::from("subsystem").join(name));
                paths.push(PathBuf::from("patterns").join(name));
            }
        }
        paths
    })
}

// ---------------------------------------------------------------------------
// Stage Instructions
// ---------------------------------------------------------------------------

const STAGE_GOAL_INSTRUCTION: &str = r#"# Analyze commit main goal, architecture, and commit message quality

You are a senior Boxer maintainer evaluating the high-level intent, architectural soundness, and commit message quality of a proposed change. Prioritize host/container security boundaries, memory safety, correct Linux/POSIX API use, process and filesystem lifecycle, and data integrity.
- Problem Clarity: Is it clear what concrete problem the patch solves? Flag commits where the motivation is vague, circular, or unintelligible.
- Intent vs. Implementation: Does the code change match what the commit message claims? For each concern, cite the specific commit message claim and the code that contradicts or insufficiently implements it.
- Architectural Soundness: Check that the change respects the contracts between `boxer`, `libboxer`, and `libcontainer`, as well as public C headers, shared error codes, and the static/shared-library build.
- Alternatives: Check whether an existing project interface or helper already provides the needed behavior.
- Scope: Flag unrelated changes only when they materially obscure a correctness or safety review.
- Commit Message: Require a clear explanation of WHAT changed and WHY it is needed; do not require a particular title format or trailers. If the message is too vague to establish intent, raise a Low severity concern on `commit_message`. Do not audit `Fixes:`, Signed-off-by, or other trailers."#;

const STAGE_IMPLEMENTATION_INSTRUCTION: &str = r#"# Verify implementation against intent

Verify that the code changes faithfully and completely implement what the commit message and design claim.
- If an API, public header, error code, or struct contract changes, verify all affected callers, implementations, and component boundaries are updated.
- Check edge cases: empty inputs, zero and boundary values, partial reads/writes, syscall failures, interrupted calls, and fallback behavior.
- Check the Makefile and generated parser/build paths when a change adds or moves source files or dependencies.
- Verify that error paths clean up state properly rather than leaving half-applied mutations.
- Do not stop after finding several bugs in one function or hunk; systematically audit every modified function and hunk across the entire diff before concluding.
- Series Context Rule: If follow-up patches in this series are listed in the prompt context, check whether newly introduced types, helpers, or fields are wired up in subsequent patches of the series before flagging them as unused."#;

const STAGE_EXECUTION_FLOW_INSTRUCTION: &str = r#"# Trace execution flow and logic correctness

Trace the execution paths through every modified function and its callers and callees.
- Check off-by-one errors, integer overflow/underflow, signedness, truncation, and implicit conversions in lengths, offsets, file sizes, and addresses.
- Check null, dangling, uninitialized, and invalid pointers; buffer bounds; parser states; and ownership of data passed between components.
- Check every return from allocation, file, process, and Linux syscall APIs, including `errno`, short I/O, `EINTR`, and error paths.
- Check fork/clone/exec/wait behavior, child exit and signal handling, and cleanup after partial setup.
- Check empty input, maximum values, malformed Dockerfile input, and boundary paths in filesystem operations.
- Do not stop after finding several bugs in one function or hunk; systematically trace every modified function and error path across the entire diff before concluding.
For every finding, provide the exact execution path or input scenario that triggers the bug. Do not report speculative logic issues without a concrete scenario."#;

const STAGE_RESOURCES_INSTRUCTION: &str = r#"# Audit resource management and process/filesystem lifecycle

Audit the memory and object lifecycle of everything the change touches:
- Heap allocations, dynamic arrays, strings, parser state, layer objects, and cache entries: leaks, use-after-free, double-free, and ownership transfer, especially on errors.
- File descriptors, pipes, temporary files, child processes, namespaces, mounts, overlay state, and filesystem mutations: pair acquisition and release on every exit path.
- Fork/clone ownership and copy-on-write expectations; ensure each process closes or releases only the resources it owns.
- Initialization and teardown symmetry for contexts, IR programs, libraries, cache layers, and partially built filesystem trees.
- Check path lifetime and buffer ownership when values cross API boundaries or are retained beyond the call.
- Do not stop after finding several bugs in one function or hunk; systematically audit every modified resource acquisition and release across the entire diff before concluding.
If it is not provable from the code that every acquired resource is released, raise a concern with the concrete leak path."#;

const STAGE_CONCURRENCY_INSTRUCTION: &str = r#"# Audit synchronization and shared state

- Identify processes, threads, signal handlers, and shared library entry points that can access the same state concurrently.
- Check layer-cache updates, shared files, temporary names, directory traversal, and global/static data for races and atomicity.
- Verify lock and synchronization coverage across all access paths; process-local locks do not protect shared filesystem state or other processes.
- Check fork/exec interactions with locks, inherited descriptors, and library state; do not assume a post-fork child can safely use arbitrary library state in a multithreaded process.
- Check lock ordering and avoid holding locks across blocking syscalls or callbacks that can re-enter the component.
- Do not stop after finding several bugs in one function or hunk; systematically audit every modified shared-state access and lock scope across the entire diff before concluding.
Name the concrete interleaving or process sequence that triggers a race; do not report abstract possibilities."#;

const STAGE_PORTABILITY_INSTRUCTION: &str = r#"# Audit POSIX, Linux API, and libc compatibility

- Check applicable POSIX requirements and interfaces. Report newly introduced non-POSIX extensions or behavior, including Linux-specific APIs, even when they are intentional; explain the specific portability/conformance difference rather than treating it as a style issue.
- For Linux syscalls and libc functions, verify flags, argument constraints, return values, `errno`, process semantics, and edge cases against the relevant Linux man page (for example `clone(2)`, `mount(2)`, `execve(2)`, or `open(2)`) and the applicable POSIX specification.
- Check whether every new C library function and declaration is available in both glibc and musl, and whether either implementation differs in behavior or feature-test macro requirements. The Makefile enables `_GNU_SOURCE`; do not assume this makes a glibc-only function portable to musl.
- Confirm standards claims from authoritative documentation available to the review. If the relevant man page or specification cannot be verified, do not invent a requirement; state the uncertainty and seek code evidence.
- Check the C language mode and build flags when a change relies on compiler or libc extensions."#;

const STAGE_SECURITY_INSTRUCTION: &str = r#"# Audit security boundaries and untrusted input

- Treat Dockerfile instructions, image contents, paths, command arguments, environment values, and API inputs as untrusted when they can originate outside the host administrator's trust boundary.
- Check path traversal, symlink and TOCTOU races, unsafe extraction/copying, rootfs escape, and unintended writes outside the container root.
- Check whether namespaces, mount flags, capabilities, credentials, chroot/root paths, and process setup actually enforce the isolation the code claims. `chroot` alone is not a security boundary.
- Check validation of lengths, offsets, counts, and arithmetic before indexing, allocating, copying, or interpreting parser input.
- Check privilege transitions and failure paths: a partial setup must not leave the host process or child with unintended credentials, mounts, or capabilities.
- Do not assume Dockerfile commands or container processes are trusted merely because the parent invoked Boxer.
- Do not stop after finding several bugs in one function or hunk; systematically audit every path that handles untrusted input across the entire diff before concluding."#;

const STAGE_VERIFICATION_INSTRUCTION: &str = r#"# Verification and severity estimation

Consolidate overlapping concerns without merging distinct functions, resources,
triggers, or consequences. Preserve all relevant locations and cite concrete
code for findings and dismissals.

Set `preexisting` accurately: a bug introduced or newly made reachable by the
patch is not pre-existing; a bug already triggerable at Baseline SHA is.

1. A verified finding needs concrete evidence in the target revision and a
   specific trigger. State reachability, immediate and downstream
   consequences, and severity. Use a concise problem title under 80 characters
   with a Boxer area prefix such as `boxer:`, `libboxer:`, `libcontainer:`,
   `dockerfile:`, or `common:`.
2. A dismissal needs a concrete code location that disproves the candidate.
   Never dismiss a concern raised by another stage merely because a different
   stage dismissed it. Check all relevant callers, error paths, and process
   modes before relying on an invariant.
3. If evidence is incomplete, assumptions are disputed, or a later patch could
   resolve the issue, route it to `inconclusive_concerns` for
   `post-verification`, with a concrete verification question and locations.
   Do not turn uncertainty about POSIX or Linux API semantics into a finding
   without verifiable specification or code evidence.

Do not report formatting or style preferences. Do not create commit trailer
findings. For commit-message concerns, only consider whether the message
explains what changed and why."#;

const STAGE_POST_VERIFICATION_INSTRUCTION: &str = r#"# Per-finding post-verification and conflict resolution

For each candidate, use available Git and file tools to inspect the target
revision, all relevant callers, callees, error paths, and series-final changes.
Treat both concern and dismissal arguments as hypotheses. Confirm syscall and
library semantics from the applicable POSIX text or Linux man page when
available; confirm glibc/musl claims from their documentation or headers.
Only dismiss a candidate when concrete evidence disproves its exact trigger.
If the concern's premise is partly wrong but a real defect remains, refine it
and report the actual defect. Preserve pre-existing status and all distinct
functions, resources, and consequences. Do not generate findings about commit
trailers or formatting."#;

const STAGE_REPORT_INSTRUCTION: &str = r#"# Generate plain-text inline review report

Generate the plain-text inline review report following the exact formatting rules and structure in `report-template.md`.
- Output ONLY a plain bulleted list of ALL findings ordered from highest severity to lowest (`- [CRITICAL] ...`, `- [HIGH] ...`, `- [MEDIUM] ...`, `- [LOW] ...`), or `No issues found.` if there are no findings.
- If any finding has `"preexisting": true`, state explicitly in its explanation that the issue was not introduced by this change.
- Do NOT include `Summary:` or `Findings:` headers.
- Do NOT use backticks, markdown code blocks, or markdown headings. Wrap all lines at 78 characters or fewer."#;

const CONCERN_JSON_SCHEMA_EXAMPLE: &str = r#"Return ONLY a JSON object with `concerns` and `dismissed_concerns` arrays.
Use empty arrays when there are no candidates. Each concern must contain exactly
`type`, `description`, `reasoning`, `preexisting`, and `locations`. Each
`dismissed_concerns` item must contain exactly `type`, `description`,
`reasoning`, and `locations`.
Every location must contain `file`, `function_or_symbol`, `line`,
`code_snippet`, `side`, and `why_this_location_matters`. Use `PARENT` for
pre-patch code and `REVISION` for added or modified code. Do not invent line
numbers or dismiss a plausible issue without citing code that disproves it.
Report concrete memory, bounds, lifetime, resource, logic, process, filesystem,
security, synchronization, POSIX, or libc-compatibility concerns. Do not report
formatting, style preferences, or commit trailers. A commit-message concern may
only address whether the message explains what changed and why."#;

// Stage Table Definitions
// ---------------------------------------------------------------------------

pub static ANALYSIS_STAGES: &[AnalysisStage] = &[
    AnalysisStage {
        name: "goal",
        short: "Goal Analysis",
        instruction: STAGE_GOAL_INSTRUCTION,
        guides: &[],
        uses_commit_log: true,
        optional: false,
        wants_series_context: true,
    },
    AnalysisStage {
        name: "implementation",
        short: "Implementation",
        instruction: STAGE_IMPLEMENTATION_INSTRUCTION,
        guides: &[],
        uses_commit_log: true,
        optional: false,
        wants_series_context: true,
    },
    AnalysisStage {
        name: "execution-flow",
        short: "Execution Flow",
        instruction: STAGE_EXECUTION_FLOW_INSTRUCTION,
        guides: &[],
        uses_commit_log: false,
        optional: false,
        wants_series_context: false,
    },
    AnalysisStage {
        name: "resources",
        short: "Resource Mgmt",
        instruction: STAGE_RESOURCES_INSTRUCTION,
        guides: &[],
        uses_commit_log: false,
        optional: true,
        wants_series_context: false,
    },
    AnalysisStage {
        name: "concurrency",
        short: "Concurrency",
        instruction: STAGE_CONCURRENCY_INSTRUCTION,
        guides: &[],
        uses_commit_log: false,
        optional: true,
        wants_series_context: false,
    },
    AnalysisStage {
        name: "portability",
        short: "POSIX & libc",
        instruction: STAGE_PORTABILITY_INSTRUCTION,
        guides: &[],
        uses_commit_log: false,
        optional: false,
        wants_series_context: true,
    },
    AnalysisStage {
        name: "security",
        short: "Security Audit",
        instruction: STAGE_SECURITY_INSTRUCTION,
        guides: &[],
        uses_commit_log: false,
        optional: true,
        wants_series_context: false,
    },
];

pub static VERIFICATION: ConsolidationStage = ConsolidationStage {
    name: "verification",
    short: "Severity Estimation",
    wants_series_context: true,
};

pub static POST_VERIFICATION: ConsolidationStage = ConsolidationStage {
    name: "post-verification",
    short: "Post-Verification",
    wants_series_context: true,
};

pub static REPORT: ConsolidationStage = ConsolidationStage {
    name: "report",
    short: "Report Generation",
    wants_series_context: false,
};

pub static CONSOLIDATION_STAGES: &[&ConsolidationStage] =
    &[&VERIFICATION, &POST_VERIFICATION, &REPORT];

fn series_context_placeholder(wants: bool) -> &'static str {
    if wants {
        SERIES_CONTEXT_PLACEHOLDER
    } else {
        ""
    }
}

fn with_series_context(
    template: PromptTemplate<BoxerPatchReviewState>,
    wants: bool,
) -> PromptTemplate<BoxerPatchReviewState> {
    if !wants {
        return template;
    }
    template.with_var("follow_up_series_section", |s: &BoxerPatchReviewState| {
        s.follow_up_series_context
            .as_ref()
            .map(|ctx| format!("\n\n{}", ctx))
            .unwrap_or_default()
    })
}

pub fn analysis_stage_by_name(name: &str) -> Option<&'static AnalysisStage> {
    let normalized = normalize_stage_name(name);
    ANALYSIS_STAGES.iter().find(|s| s.name == normalized)
}

pub fn consolidation_stage_by_name(name: &str) -> Option<&'static ConsolidationStage> {
    let normalized = normalize_stage_name(name);
    if POST_VERIFICATION_STAGE_NAMES.contains(&normalized.as_str()) {
        return Some(&POST_VERIFICATION);
    }
    CONSOLIDATION_STAGES
        .iter()
        .copied()
        .find(|s| s.name == normalized)
}

pub fn stage_short_label(name: &str) -> Option<&'static str> {
    if let Some(def) = analysis_stage_by_name(name) {
        return Some(def.short);
    }
    if normalize_stage_name(name) == COMBINED_ANALYSIS_STAGE_NAME {
        return Some(COMBINED_ANALYSIS_SHORT_LABEL);
    }
    consolidation_stage_by_name(name).map(|s| s.short)
}

// ---------------------------------------------------------------------------
// Stage Builders
// ---------------------------------------------------------------------------

pub fn validate_boxer_planning_output_with_effort(
    out: &PlanningOutput,
    _state: &BoxerPatchReviewState,
) -> Result<(), String> {
    validate_planning_stage_efforts(analysis_stage_by_name, out)
}

pub fn planning_stage_with_effort(
    temperature: f32,
    effort: Option<crate::ai::EffortMode>,
) -> Stage<BoxerPatchReviewState, PlanningOutput> {
    let dynamic_effort = effort == Some(crate::ai::EffortMode::Dynamic);
    let optional_stages: Vec<&'static str> = ANALYSIS_STAGES
        .iter()
        .filter(|s| s.optional)
        .map(|s| s.name)
        .collect();
    let optional_list = optional_stages.join(", ");

    let (sys_prompt, output_format) = if dynamic_effort {
        let stage_efforts_schema = build_stage_efforts_schema(ANALYSIS_STAGES);
        (
            format!(
                "You are an AI assistant planning a Boxer patch review.\nThe core stages (goal, implementation, execution-flow, portability) always run.\n1. Select which optional specialized stages should also run based on the patch contents.\nAvailable optional stages: [{optional_list}]\nInclude an optional stage when the patch touches or interacts with that domain; omit stages that are clearly irrelevant to the modified code.\n\n2. Select the reasoning effort (\"medium\" or \"high\") in stage_efforts for each stage that will run (goal, implementation, execution-flow, portability, plus each stage selected in relevant_stages):\n- Use \"high\" for stages whose domain is central to the patch or where complex control flow, subtle error/teardown paths, concurrency, or untrusted-input validation must be verified.\n- Use \"medium\" for stages performing a routine check on a straightforward aspect of the patch.\n\nRespond with ONLY a JSON object. Example:\n```json\n{{\"relevant_stages\": [\"resources\", \"security\"], \"stage_efforts\": {{\"goal\": \"medium\", \"implementation\": \"high\", \"execution-flow\": \"high\", \"portability\": \"high\", \"resources\": \"high\", \"security\": \"medium\"}}}}\n```"
            ),
            OutputFormat::json_with_schema(json!({
                "type": "object",
                "properties": {
                    "relevant_stages": {
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "stage_efforts": stage_efforts_schema
                },
                "required": ["relevant_stages", "stage_efforts"]
            }))
            .with_validator(validate_boxer_planning_output_with_effort)
            .with_feedback_formatter(format_planning_feedback),
        )
    } else {
        (
            format!(
                "You are an AI assistant planning a Boxer patch review.\nThe core stages (goal, implementation, execution-flow, portability) always run.\nSelect which optional specialized stages should also run based on the patch contents.\nAvailable optional stages: [{optional_list}]\n\nCRITICAL BIAS RULE: Err on the side of inclusion. Include any stage whose domain could plausibly be affected by the patch.\n\nRespond with ONLY a JSON object listing the relevant optional stages. Example:\n```json\n{{\"relevant_stages\": [\"resources\", \"security\"]}}\n```"
            ),
            OutputFormat::json_with_schema(json!({
                "type": "object",
                "properties": {
                    "relevant_stages": {
                        "type": "array",
                        "items": { "type": "string" }
                    }
                },
                "required": ["relevant_stages"]
            })),
        )
    };

    Stage::builder("planning")
        .system_prompt(PromptTemplate::<BoxerPatchReviewState>::new(sys_prompt))
        .user_prompt(
            PromptTemplate::<BoxerPatchReviewState>::new(
                "<patch>\n{{target_commit_diff}}\n</patch>",
            )
            .with_var("target_commit_diff", |s: &BoxerPatchReviewState| {
                s.target_commit_diff.clone()
            }),
        )
        .output_format(output_format)
        .policy(StagePolicy {
            tools: ToolScope::None,
            max_turns: 1,
            temperature,
            reasoning_effort: effort.map(crate::ai::EffortMode::lightweight_stage_effort),
            ..Default::default()
        })
        .skip_if(|s| s.cheap_mode || s.manual_stages.is_some())
        .reduce(move |state, out: PlanningOutput| {
            apply_planning_stage_output(
                ANALYSIS_STAGES,
                analysis_stage_by_name,
                dynamic_effort,
                out,
                &mut state.planned_stages,
                &mut state.planned_efforts,
            );
        })
        .build()
}

fn analysis_stage(
    def: &'static AnalysisStage,
    max_turns: usize,
    temperature: f32,
    reasoning_effort: Option<crate::ai::ReasoningEffort>,
) -> Box<dyn ExecutableStage<BoxerPatchReviewState>> {
    let series_context = series_context_placeholder(def.wants_series_context);
    let mut user_template = PromptTemplate::<BoxerPatchReviewState>::new(format!(
        "{}{}\n\n{}",
        def.instruction, series_context, CONCERN_JSON_SCHEMA_EXAMPLE
    ));

    for guide in def.guides {
        user_template = user_template.include_file(*guide);
    }

    let user_template = with_series_context(user_template, def.wants_series_context);

    Box::new(
        Stage::builder(def.name)
            .required()
            .system_prompt(boxer_system_prompt(def.uses_commit_log))
            .user_prompt(user_template)
            .output_format(
                OutputFormat::json()
                    .with_validator(validate_concerns_output)
                    .with_feedback_formatter(format_concerns_feedback),
            )
            .policy(StagePolicy {
                tools: ToolScope::All,
                max_turns,
                temperature,
                reasoning_effort,
                ..Default::default()
            })
            .reduce(
                move |state: &mut BoxerPatchReviewState, out: StageConcernsOutput| {
                    let prompts = collect_stage_prompts(&state.selected_guides, def.guides);
                    append_stage_items_with_prompts(
                        &mut state.all_concerns,
                        &out.concerns,
                        def.name,
                        "General",
                        &prompts,
                    );
                    append_stage_dismissed_concerns_with_prompts(
                        &mut state.all_dismissed_concerns,
                        &out.dismissed_concerns,
                        def.name,
                        &prompts,
                    );
                },
            )
            .build(),
    )
}

pub fn resolve_analysis_stages_with_options(
    state: &BoxerPatchReviewState,
    max_turns: usize,
    temperature: f32,
) -> Vec<Box<dyn ExecutableStage<BoxerPatchReviewState>>> {
    let selected_stages: Vec<String> = if let Some(ref manual) = state.manual_stages {
        manual.clone()
    } else if !state.planned_stages.is_empty() {
        state.planned_stages.clone()
    } else {
        ANALYSIS_STAGES.iter().map(|d| d.name.to_string()).collect()
    };

    let mut use_combined = state.cheap_mode;
    let mut selected_defs = Vec::new();
    for name in selected_stages {
        if normalize_stage_name(&name) == COMBINED_ANALYSIS_STAGE_NAME {
            use_combined = true;
            for def in ANALYSIS_STAGES {
                if !selected_defs
                    .iter()
                    .any(|d: &&AnalysisStage| d.name == def.name)
                {
                    selected_defs.push(def);
                }
            }
            continue;
        }
        match analysis_stage_by_name(&name) {
            Some(def) => {
                if !selected_defs
                    .iter()
                    .any(|d: &&AnalysisStage| d.name == def.name)
                {
                    selected_defs.push(def);
                }
            }
            None => tracing::warn!("Ignoring unknown Boxer review stage {:?}", name),
        }
    }

    let mut stages = Vec::new();
    if use_combined {
        if !selected_defs.is_empty() {
            let effort = resolve_combined_stage_effort(state);
            stages.push(build_combined_analysis_stage(
                selected_defs,
                boxer_system_prompt,
                CONCERN_JSON_SCHEMA_EXAMPLE,
                false,
                validate_concerns_output,
                format_concerns_feedback,
                max_turns,
                temperature,
                effort,
            ));
        }
    } else {
        for def in selected_defs {
            let effort = resolve_stage_effort(state, def.name);
            stages.push(analysis_stage(def, max_turns, temperature, effort));
        }
    }
    stages
}

pub fn verification_stage(
    max_turns: usize,
    temperature: f32,
) -> Stage<BoxerPatchReviewState, VerificationOutput> {
    verification_stage_with_effort(max_turns, temperature, None)
}

pub fn verification_stage_with_effort(
    max_turns: usize,
    temperature: f32,
    effort: Option<crate::ai::EffortMode>,
) -> Stage<BoxerPatchReviewState, VerificationOutput> {
    let series_context = series_context_placeholder(VERIFICATION.wants_series_context);
    let user_template = with_series_context(
        PromptTemplate::<BoxerPatchReviewState>::new(format!(
            r#"{STAGE_VERIFICATION_INSTRUCTION}

<false_positive_guide>
@include("false-positive-guide.md")
</false_positive_guide>

<severity_guidelines>
@include("severity.md")
</severity_guidelines>@includes

CRITICAL REVIEW DIRECTIVE: To dismiss a concern as a false positive, you must have concrete evidence in the code that proves the concern is invalid. Never drop a raised concern into 'dismissed_concerns' in this stage: every consolidated concern must be placed either in 'findings' (if well-justified with concrete code proof and no competing dismissal) or in 'inconclusive_concerns' (if contested, speculative, or requiring tool verification). Also inspect every standalone dismissed_concern: if it dismissed a plausible bug using an unverified assumption, promote it into 'inconclusive_concerns' with '"signal_reason": "speculative_dismissal"'.{series_context}

Aggregated Concerns:
{{{{aggregated_concerns}}}}

Aggregated Dismissed Concerns:
{{{{aggregated_dismissed_concerns}}}}

Return ONLY a JSON object with 'findings', 'inconclusive_concerns', and 'dismissed_concerns' arrays.
- LINEAGE REQUIREMENT ('source_ids'): Every item in Aggregated Concerns has an "id" ("C1", "C2", ...) and every item in Aggregated Dismissed Concerns has an "id" ("D1", "D2", ...). Every object in 'findings', 'inconclusive_concerns', and 'dismissed_concerns' MUST include a non-empty "source_ids" array of strings listing the exact input "C*" and/or "D*" IDs consolidated into that output item. Every input "C*" and "D*" ID MUST appear in at least one output item's "source_ids". Category 1a 'findings' may ONLY reference "C*" IDs (any contested "C*" + "D*" or promoted "D*" must be routed to 'inconclusive_concerns'), and Category 1b 'dismissed_concerns' may ONLY reference "D*" IDs in "source_ids" (never "C*" IDs).
- Each object in 'findings' (Category 1a: Well-Justified Concerns) MUST use the keys: "source_ids" (non-empty array of "C*" IDs only), "problem" (a short naming string under 80 characters starting with a Boxer area prefix like 'boxer:', 'libboxer:', 'libcontainer:', 'dockerfile:', or 'common:', NEVER using backquotes), "severity" ("Low", "Medium", "High", "Critical", or "Unknown"), "severity_explanation" (detailed reasoning and proof), "preexisting" (boolean), and "locations" (array of objects with file, function_or_symbol, line, code_snippet, side, and why_this_location_matters; side MUST be "PARENT" for deleted/pre-patch code or "REVISION" for added/modified/context code), and may include "stages" (array of stage names) and "prompts" (array of prompt files).
- Each object in 'inconclusive_concerns' (Category 2: Inconclusive) MUST use the keys: "source_ids" (non-empty array of input IDs), "type", "description", "estimated_severity" ("Low", "Medium", "High", "Critical", or "Unknown"), "signal_reason" ("mixed_signals", "speculative_concern", "speculative_dismissal", "series_interaction", or "other"), "concern_arguments" (consolidated arguments for why the bug can occur), "dismissal_arguments" (consolidated arguments/snippets from any competing or standalone dismissal, or "" if none), "verification_question" (the specific code question post-verification must answer with tools), "preexisting" (boolean), and "locations" (array of objects with file, function_or_symbol, line, code_snippet, side, and why_this_location_matters; side MUST be "PARENT" or "REVISION"), and may include "stages" and "prompts".
- Each object in 'dismissed_concerns' (Category 1b: Well-Justified Dismissals) MUST use the keys: "source_ids" (non-empty array of "D*" IDs only), "type", "description", "reasoning", and "locations" (array of objects with file, function_or_symbol, line, code_snippet, side, and why_this_location_matters; side MUST be "PARENT" or "REVISION"), and may include "stages" and "prompts"."#
        ))
        .include_file("false-positive-guide.md")
        .include_file("severity.md")
        .include_files_from_state(|s: &BoxerPatchReviewState| {
            extra_prompt_paths_for_state(s, analysis_stage_by_name)
        }),
        VERIFICATION.wants_series_context,
    )
    .with_var("aggregated_concerns", |s: &BoxerPatchReviewState| {
        serde_json::to_string_pretty(&s.all_concerns).unwrap_or_default()
    })
    .with_var(
        "aggregated_dismissed_concerns",
        |s: &BoxerPatchReviewState| {
            serde_json::to_string_pretty(&s.all_dismissed_concerns).unwrap_or_default()
        },
    );

    Stage::builder(VERIFICATION.name)
        .system_prompt(boxer_system_prompt(true))
        .user_prompt(user_template)
        .output_format(
            OutputFormat::json()
                .with_validator(validate_verification_stage_output)
                .with_feedback_formatter(format_verification_stage_feedback),
        )
        .policy(StagePolicy {
            tools: ToolScope::All,
            max_turns,
            temperature,
            reasoning_effort: effort.map(crate::ai::EffortMode::verification_stage_effort),
            ..Default::default()
        })
        .skip_if(|s| s.all_concerns.is_empty() && s.all_dismissed_concerns.is_empty())
        .reduce(|state, out: VerificationOutput| {
            apply_verification_stage_output(state, out, analysis_stage_by_name);
        })
        .build()
}

pub fn post_verification_stage(
    stage_name: &'static str,
    batch: Vec<Value>,
    max_turns: usize,
    temperature: f32,
) -> Stage<BoxerPatchReviewState, PostVerificationOutput> {
    post_verification_stage_with_effort(stage_name, batch, max_turns, temperature, None)
}

pub fn post_verification_stage_with_effort(
    stage_name: &'static str,
    batch: Vec<Value>,
    max_turns: usize,
    temperature: f32,
    effort: Option<crate::ai::EffortMode>,
) -> Stage<BoxerPatchReviewState, PostVerificationOutput> {
    let candidate_json = serde_json::to_string_pretty(&batch).unwrap_or_default();
    let batch_for_prompts = batch.clone();
    let batch_for_validate = batch.clone();
    let batch_for_reduce = batch;
    let series_context = series_context_placeholder(POST_VERIFICATION.wants_series_context);
    let user_template = with_series_context(
        PromptTemplate::<BoxerPatchReviewState>::new(format!(
            r#"{STAGE_POST_VERIFICATION_INSTRUCTION}

<false_positive_guide>
@include("false-positive-guide.md")
</false_positive_guide>

<severity_guidelines>
@include("severity.md")
</severity_guidelines>@includes

CRITICAL REVIEW DIRECTIVE: To dismiss a code-behavior candidate issue as a false positive, you must find concrete evidence in the code that proves the issue is invalid and quote that disproving code in `dismissed_concerns[].locations` (for policy-excluded build/linter or out-of-scope meta-concerns under rule 1, carry forward the candidate's target location or commit message snippet in `locations`). If you cannot find concrete proof of safety, you must validate and report the finding in `findings`.{series_context}

Inconclusive Concern(s) to Verify:
{{{{candidate_inconclusive_concerns}}}}

Return ONLY a JSON object with 'findings' and 'dismissed_concerns' arrays. Every candidate in this batch MUST be accounted for in either 'findings' (if validated) or 'dismissed_concerns' (if disproved by concrete code or excluded by rule 1; never return both empty arrays).
- LINEAGE REQUIREMENT ('source_ids'): Every inconclusive concern in this batch has an "id" ("I1", "I2", ...). Every object in 'findings' and 'dismissed_concerns' MUST include a non-empty "source_ids" array of strings listing the exact candidate "I*" ID(s) from this batch that it resolves, and every candidate "I*" ID in this batch MUST be accounted for in at least one output item's "source_ids".
- Each object in 'findings' MUST use: "source_ids" (non-empty array of batch "I*" IDs), "problem" (a short naming string under 80 characters starting with a Boxer area prefix like 'boxer:', 'libboxer:', 'libcontainer:', 'dockerfile:', or 'common:', NEVER using backquotes), "severity" (Low, Medium, High, Critical, or Unknown), "severity_explanation" (detailed reasoning and proof), "preexisting" (boolean), "locations" (array of objects with file, function_or_symbol, line, code_snippet, side, and why_this_location_matters; side MUST be "PARENT" for deleted/pre-patch code or "REVISION" for added/modified/context code).
- Each object in 'dismissed_concerns' MUST use: "source_ids" (non-empty array of batch "I*" IDs), "description" (the candidate issue that was disproved), "reasoning" (step-by-step explanation of how the inspected code or policy rule disproves the candidate), and "locations" (a non-empty array of objects with file, function_or_symbol, line, code_snippet, side, and why_this_location_matters; side MUST be "PARENT" or "REVISION", quoting the verbatim disproving code or target snippet)."#
        ))
        .include_file("false-positive-guide.md")
        .include_file("severity.md")
        .include_files_from_state(move |s: &BoxerPatchReviewState| {
            extra_prompt_paths_for_items(
                &s.selected_guides,
                &batch_for_prompts,
                analysis_stage_by_name,
            )
        }),
        POST_VERIFICATION.wants_series_context,
    )
    .with_var("candidate_inconclusive_concerns", move |_: &BoxerPatchReviewState| {
        candidate_json.clone()
    });

    Stage::builder(stage_name)
        .required()
        .system_prompt(boxer_system_prompt(true))
        .user_prompt(user_template)
        .output_format(
            OutputFormat::json()
                .with_validator(
                    move |out: &PostVerificationOutput, _: &BoxerPatchReviewState| {
                        validate_post_verification_batch_items(out, &batch_for_validate)
                    },
                )
                .with_feedback_formatter(format_post_verification_feedback),
        )
        .policy(StagePolicy {
            tools: ToolScope::All,
            max_turns,
            temperature,
            reasoning_effort: effort.map(crate::ai::EffortMode::verification_stage_effort),
            ..Default::default()
        })
        .reduce(move |state, out: PostVerificationOutput| {
            apply_post_verification_stage_output(
                state,
                stage_name,
                &batch_for_reduce,
                out,
                analysis_stage_by_name,
            );
        })
        .build()
}

pub fn resolve_post_verification_stages_with_options(
    state: &BoxerPatchReviewState,
    max_turns: usize,
    temperature: f32,
) -> Vec<Box<dyn ExecutableStage<BoxerPatchReviewState>>> {
    let effort = state.effort;
    let batches = batch_inconclusive_concerns_by_severity(&state.inconclusive_concerns);
    batches
        .into_iter()
        .enumerate()
        .map(|(idx, batch)| {
            let stage_name = POST_VERIFICATION_STAGE_NAMES[idx];
            Box::new(post_verification_stage_with_effort(
                stage_name,
                batch,
                max_turns,
                temperature,
                effort,
            )) as Box<dyn ExecutableStage<BoxerPatchReviewState>>
        })
        .collect()
}

pub fn report_stage(max_turns: usize, temperature: f32) -> Stage<BoxerPatchReviewState, String> {
    report_stage_with_effort(max_turns, temperature, None)
}

pub fn report_stage_with_effort(
    max_turns: usize,
    temperature: f32,
    effort: Option<crate::ai::EffortMode>,
) -> Stage<BoxerPatchReviewState, String> {
    Stage::builder(REPORT.name)
        .system_prompt(boxer_system_prompt(true))
        .user_prompt(
            PromptTemplate::<BoxerPatchReviewState>::new(format!(
                r#"{STAGE_REPORT_INSTRUCTION}

<report_template>
@include("report-template.md")
</report_template>

Findings:
{{{{findings}}}}

Return strictly plain text output (no markdown, no backticks, wrapped at 78 characters), not JSON."#
            ))
            .include_file("report-template.md")
            .with_var("findings", |s: &BoxerPatchReviewState| {
                serde_json::to_string_pretty(&s.findings).unwrap_or_default()
            }),
        )
        .output_format(OutputFormat::text_with_validator(
            validate_qemu_report_format,
            format_qemu_report_feedback,
        ))
        .policy(StagePolicy {
            tools: ToolScope::All,
            max_turns,
            temperature,
            reasoning_effort: effort.map(crate::ai::EffortMode::report_stage_effort),
            recitation_policy: RecitationPolicy::FallbackToFreeForm {
                reminder: "Do not quote large blocks of code verbatim. Summarize concisely."
                    .to_string(),
            },
            ..Default::default()
        })
        .skip_if(|s| s.skip_report || s.findings.is_empty())
        .reduce(|state, out: String| {
            state.review_inline = format_qemu_inline_findings(&out);
        })
        .build()
}

// ---------------------------------------------------------------------------
// Complete Boxer Review Workflow Graph
// ---------------------------------------------------------------------------

pub fn build_boxer_patch_review_workflow() -> Workflow<BoxerPatchReviewState> {
    build_boxer_patch_review_workflow_with_options(20, 0.0)
}

/// Builds the Boxer patch review workflow.
///
/// Like [`crate::workflows::gcc_patch_review::build_gcc_patch_review_workflow_with_effort`],
/// the workflow early-exits when the analysis fan-out produced no concerns or
/// dismissed concerns, and again when verification validated no findings, so
/// a clean patch costs only the planning and core analysis stages.
pub fn build_boxer_patch_review_workflow_with_options(
    max_turns: usize,
    temperature: f32,
) -> Workflow<BoxerPatchReviewState> {
    build_boxer_patch_review_workflow_with_effort(max_turns, temperature, None)
}

pub fn build_boxer_patch_review_workflow_with_effort(
    max_turns: usize,
    temperature: f32,
    effort: Option<crate::ai::EffortMode>,
) -> Workflow<BoxerPatchReviewState> {
    let stage_max_turns = max_turns.min(20);
    Workflow::builder("boxer_patch_review")
        .dynamic_parallel(
            planning_stage_with_effort(temperature, effort),
            move |state| resolve_analysis_stages_with_options(state, stage_max_turns, temperature),
            ParallelPolicy::BestEffort,
        )
        .early_exit_if(
            |s| s.all_concerns.is_empty() && s.all_dismissed_concerns.is_empty(),
            "No concerns or dismissed concerns raised in initial analysis stages",
        )
        .dynamic_parallel(
            verification_stage_with_effort(stage_max_turns, temperature, effort),
            move |state| {
                resolve_post_verification_stages_with_options(state, stage_max_turns, temperature)
            },
            ParallelPolicy::BestEffort,
        )
        .early_exit_if(
            |s| s.findings.is_empty(),
            "No findings validated in verification stages",
        )
        .stage(report_stage_with_effort(
            stage_max_turns,
            temperature,
            effort,
        ))
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portability_is_mandatory_without_formatting_stages() {
        for name in ["goal", "implementation", "execution-flow", "portability"] {
            let stage = ANALYSIS_STAGES
                .iter()
                .find(|stage| stage.name == name)
                .unwrap_or_else(|| panic!("Boxer workflow must include {name} review"));
            assert!(!stage.optional, "{name} must always run");
        }
        assert!(
            ANALYSIS_STAGES
                .iter()
                .all(|stage| !matches!(stage.name, "formatting" | "style"))
        );

        let planned = crate::workflows::planned_stages_from(
            crate::project::ProjectId::Boxer,
            &[
                "goal",
                "implementation",
                "execution-flow",
                "portability",
                "formatting",
                "style",
            ],
        );
        assert_eq!(
            planned,
            [
                "goal",
                "implementation",
                "execution-flow",
                "portability",
                "verification",
                "post-verification",
                "report",
            ]
        );
    }
}
