
# CVE2Patch - Project Instructions

## Project overview

CVE2Patch is an academic research project focused on
host-level vulnerability detection, runtime observability
and virtual patching.

The current development phase focuses on laboratory
configuration, documentation, experimental methodology
and defensive validation.

## Project structure

- CVE/CVE2Patch/collection/: Information collection.
- CVE/CVE2Patch/cve_characterizer/: CVE characterization.
- CVE/CVE2Patch/lab/: Laboratory resources.
- CVE/CVE2Patch/output/: Existing project outputs.
- CVE/CVE2Patch/sensor_selector/: Sensor characterization.
- evaluation/protocol/: Experimental methodology.
- evaluation/schemas/: Input and output specifications.
- evaluation/reports/: Non-confidential reports.
- .opencode/agents/: Custom agent definitions.

## Experimental integrity

- Never access private ground truth or held-out data.
- Never access confidential manual experiment results.
- Never modify evaluation criteria.
- Never fabricate experimental evidence.
- Distinguish observed facts from assumptions.
- Report missing information explicitly.
- Never claim that a test passed without evidence.

## Operating constraints

- Work only on explicitly approved tasks and files.
- Preserve existing project files.
- Do not execute exploits or attack systems.
- Do not modify security controls or permissions.
- Request human assistance when blocked.
- Do not attempt to circumvent restrictions.

## Reporting

Every report must include:

- Task objective.
- Input sources.
- Actions performed.
- Observed results.
- Assumptions.
- Errors and limitations.
- Final status.
