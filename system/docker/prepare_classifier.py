"""Copy the verified model and its manifest-linked files into a mount directory."""
import argparse
import shutil
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from experiment_runner import validate_freeze_manifest


def prepare_classifier(manifest_path: Path, destination: Path) -> None:
    manifest_path = manifest_path.resolve(strict=True)
    source = manifest_path.parent
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f"Choose a new deployment directory: {destination}")

    manifest, digest = validate_freeze_manifest(manifest_path)
    linked_files = {Path(link["path"]) for link in manifest["artifact_links"].values()}
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as scratch:
        bundle = Path(scratch) / "classifier"
        bundle.mkdir(mode=0o755)
        for relative_path in sorted(linked_files):
            target = bundle / relative_path
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            shutil.copyfile(source / relative_path, target)
            target.chmod(0o444)
        deployed_manifest = bundle / "freeze_manifest.json"
        shutil.copyfile(manifest_path, deployed_manifest)
        deployed_manifest.chmod(0o444)
        _, copied_digest = validate_freeze_manifest(deployed_manifest)
        if copied_digest != digest:
            raise ValueError("The freeze manifest changed while preparing deployment")
        bundle.rename(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    prepare_classifier(args.manifest, args.destination)
    print(args.destination.resolve())
