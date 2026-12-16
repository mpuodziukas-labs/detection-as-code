# Controls

This is a control template, not an operating control. Each row names a NIST control this repo supports and the command that shows it. "Supports" means the repo is evidence toward the control. It does not mean that any system has put the control in place or that the control works there.

<!-- controls:begin sha=f5ea0a27 -->
| framework | control | control title | what this repo does | proving command |
|---|---|---|---|---|
| NIST SP 800-53 Rev 5 | SI-4 | System Monitoring | Tests that each detection rule fires on its attack log and stays silent on its near-miss log. | `make test` |
| NIST CSF 2.0 | DE.AE | Adverse Event Analysis | Tests rules that detect impossible travel, brute force, new admin grants, mass download and logging stopped. | `make test` |
| NIST SP 800-53 Rev 5 | SA-11 | Developer Testing and Evaluation | Weakens each rule in a copy and requires the suite to go red. | `make mutants` |
<!-- controls:end -->

The OSCAL file [controls/assessment-results.json](controls/assessment-results.json) also holds the 2 SP 800-53 and AI RMF rows. The receipts-to-oscal tool wrote it in OSCAL 1.1.x from one run of each command. It leaves out the CSF 2.0, SSDF and AI 600-1 rows, because the tool reads only SP 800-53 and AI RMF ids. A script writes this page. To change it, edit the row source and rebuild.
