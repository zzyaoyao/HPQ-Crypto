# Release checklist

Use a clean copy of the packaged HPQ-Crypto folder. Do not merge a working
directory containing passwords, test files, private keys or IDE metadata.
Do not publish the original local Git history. The source package excludes
Git metadata. No remote repository has been created by this script.

1. Follow the root README setup. Review the project and AI contribution
   statement. Confirm the instructor's required access and deadline.
2. Run the following from the extracted root. The check never uploads files.

       python -m scripts.release_check
       git init
       git add --pathspec-from-file=release-files.txt
       git status --short
       python -m scripts.release_check --index

3. Inspect staged changes before committing. The checker uses an explicit
   path list and checks selected secret markers. It cannot recognize every
   credential, embedded image detail or prior Git commit. Never force-add
   secrets, input files, IDE configuration, raw local test logs or credentials.
4. In Phase 9 put the final PDF at report/final_report.pdf, update the report
   status page and add these lines to the root README with a real HTTPS URL.

       [Technical report](report/final_report.pdf)
       [Presentation video](https://replace-with-real-video-link)

   Add report/final_report.pdf to release-files.txt on its own line.
   Re-stage and run python -m scripts.release_check --index --final.
   Open both links as a viewer with instructor-equivalent permissions. The
   checker cannot validate access, video duration or PDF formatting.
5. Only after reviewing the exact files, commit and publish the repository
   using your chosen GitHub account. Grant the instructor read access if
   private. Keep the repository and video available throughout grading.

The phase check permits pending report and video links. Final mode requires
their presence. Use Git with support for --pathspec-from-file.
