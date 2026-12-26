## ADDED Requirements

### Requirement: Container Image Filtering in Web UI Components View
`ringobom-web` SHALL expose `container_image` (`Container Image`) in the Components kind filter and `docker` (`Docker`) / `podman` (`Podman`) in the source filter so users can inspect local container images and their metadata in the browser UI.

#### Scenario: Filtering Container Images via Web UI API
- **GIVEN** a snapshot loaded in `ringobom-web` containing Docker and Podman images
- **WHEN** `GET /api/components?kind=container_image&source=podman` is requested
- **THEN** HTTP `200 OK` is returned containing only Podman container image components
