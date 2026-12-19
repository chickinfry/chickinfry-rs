use std::{fs, path::Path};

#[test]
fn sbom_job_does_not_upload_workflow_artifacts() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows/dependency-audit.yml");
    if !path.is_file() {
        return;
    }

    let workflow = fs::read_to_string(&path).expect("read dependency-audit workflow");
    let (_, sbom_job) = workflow
        .split_once("\n  sbom:\n")
        .expect("sbom job should exist");

    assert!(!workflow.contains("actions/upload-artifact@"));
    assert!(!workflow.contains("workflow artifact"));
    assert!(!workflow.contains("gh release create"));
    assert!(
        sbom_job
            .contains("if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')")
    );
    assert!(sbom_job.contains("permissions:\n      contents: write"));
    assert!(sbom_job.contains(
        r#"gh release upload "$GITHUB_REF_NAME" "sbom/$GITHUB_REF_NAME.spdx.json" --clobber"#
    ));
}
