"""Phase 3: the worker's record of one container scan (called inside the job's completion transaction).

Inserts one `container_image_scan_results` row (worker role: INSERT/SELECT only) with the verified digests, pull
statistics and the SBOM bytes, and records audit events:

* container.image_scanned: what was pulled and scanned (digests, platform, sizes; never the SBOM);
* container.tag_digest_changed: the asset names a TAG and it now resolves to a different digest than the last scan
  (tag drift; a pinned digest can never drift, the pull refuses any other digest).

Import into SBOM management happens on the API side (app/modules/container/service.py).
"""
from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.container import ContainerImageScanResult
from app.models.project import Project
from app.models.scan_job import ScanJob
from app.scanners.schemas import AdapterResult
from app.services import audit_service


def record(db: Session, job: ScanJob, result: AdapterResult, *, worker_id: str) -> dict[str, Any]:
    image = result.container_image
    assert image is not None
    organization_id = db.execute(select(Project.organization_id).where(Project.id == job.project_id)).scalar_one()
    previous = db.execute(
        select(ContainerImageScanResult.resolved_digest, ContainerImageScanResult.platform)
        .where(ContainerImageScanResult.asset_id == job.asset_id, ContainerImageScanResult.project_id == job.project_id)
        .order_by(ContainerImageScanResult.created_at.desc()).limit(1)).first()
    row = ContainerImageScanResult(
        organization_id=organization_id, project_id=job.project_id, asset_id=job.asset_id, scan_job_id=job.id,
        image_reference=image.image_reference, registry_host=image.registry_host, repository=image.repository,
        tag=image.tag, requested_digest=image.requested_digest, resolved_digest=image.resolved_digest,
        index_digest=image.index_digest, manifest_digest=image.manifest_digest, config_digest=image.config_digest,
        manifest_media_type=image.manifest_media_type, platform=image.platform, layer_count=image.layer_count,
        compressed_bytes=image.compressed_bytes, uncompressed_bytes=image.uncompressed_bytes,
        scanner=result.scanner_id, scanner_version=result.scanner_version, sbom_format=image.sbom_format,
        sbom_sha256=image.sbom_sha256, sbom_size=len(image.sbom), sbom_content=image.sbom, import_status="pending",
        created_at=func.clock_timestamp())          # statement time: orders results even within one transaction
    db.add(row)
    db.flush()
    ids = dict(worker_id=worker_id, project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id)
    audit_service.record(
        db, "container.image_scanned", outcome="success",
        detail=f"image {image.registry_host}/{image.repository} scanned at {image.resolved_digest[:19]}",
        metadata={"scan_result_id": str(row.id), "resolved_digest": image.resolved_digest,
                  "manifest_digest": image.manifest_digest, "pinned": image.requested_digest is not None,
                  "platform": image.platform, "layer_count": image.layer_count,
                  "compressed_bytes": image.compressed_bytes, "uncompressed_bytes": image.uncompressed_bytes,
                  "sbom_sha256": image.sbom_sha256, "sbom_bytes": len(image.sbom)}, **ids)
    drift = (previous is not None and image.requested_digest is None and previous.platform == image.platform
             and previous.resolved_digest != image.resolved_digest)
    if drift:
        audit_service.record(
            db, "container.tag_digest_changed", outcome="success",
            detail=f"tag {image.tag} now resolves to a different digest",
            metadata={"tag": image.tag, "previous_digest": previous.resolved_digest, "current_digest": image.resolved_digest},
            **ids)
    return {"image_scan_result_id": str(row.id), "image_tag_drift": drift}
