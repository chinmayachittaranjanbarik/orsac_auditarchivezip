"""One-click packaging helper: zip evidence + report + manifest"""
import shutil, os
from pathlib import Path

def package_run(evidence_dir:Path, reports_dir:Path, out_zip:Path):
    base = out_zip
    if base.exists():
        base.unlink()
    shutil.make_archive(str(out_zip).replace(".zip",""), 'zip', root_dir=str(evidence_dir.parent), base_dir=str(evidence_dir.name))
    # include reports
    shutil.make_archive(str(out_zip).replace(".zip","") + "_reports", 'zip', root_dir=str(reports_dir.parent), base_dir=str(reports_dir.name))
    return str(out_zip)
