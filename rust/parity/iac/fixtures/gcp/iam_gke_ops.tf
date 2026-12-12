resource "google_project" "demo_proj" {
  name       = "demo-proj"
  project_id = "demo-proj-123"
}

resource "google_project_iam_member" "basic_owner" {
  project = google_project.demo_proj.project_id
  role    = "roles/owner"
  member  = "user:alice@example.com"
}

resource "google_project_iam_member" "impersonate" {
  project = google_project.demo_proj.project_id
  role    = "roles/iam.serviceAccountUser"
  member  = "group:devs@example.com"
}

resource "google_service_account" "app_sa" {
  account_id = "app-sa"
}

resource "google_project_iam_member" "sa_admin" {
  project = google_project.demo_proj.project_id
  role    = "roles/storage.admin"
  member  = google_service_account.app_sa.member
}

data "google_iam_policy" "bucket_pol" {
  binding {
    role    = "roles/storage.admin"
    members = ["serviceAccount:123456-compute@developer.gserviceaccount.com"]
  }
}

resource "google_storage_bucket_iam_policy" "bucket_pol_attach" {
  bucket      = "other-bucket"
  policy_data = data.google_iam_policy.bucket_pol.policy_data
}

resource "google_iam_workload_identity_pool_provider" "github_open" {
  workload_identity_pool_id          = "gh-pool"
  workload_identity_pool_provider_id = "gh-prov"
  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_iam_workload_identity_pool_provider" "github_pinned" {
  workload_identity_pool_id          = "gh-pool"
  workload_identity_pool_provider_id = "gh-safe"
  attribute_condition                = "assertion.repository_owner == 'my-org'"
  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account_key" "user_key" {
  service_account_id = google_service_account.app_sa.name
}

resource "google_compute_instance" "exposed_vm" {
  name         = "exposed-vm"
  machine_type = "e2-micro"
  zone         = "us-central1-a"
  can_ip_forward = true

  service_account {
    scopes = ["https://www.googleapis.com/auth/cloud-platform"]
  }

  network_interface {
    network = "default"
    access_config {}
  }

  metadata = {
    "serial-port-enable" = "true"
  }
}

resource "google_container_cluster" "open_gke" {
  name                 = "open-gke"
  location             = "us-central1"
  enable_legacy_abac   = true
  enable_shielded_nodes = false
  logging_service      = "none"
}

resource "google_container_node_pool" "extra_pool" {
  name    = "extra-pool"
  cluster = google_container_cluster.open_gke.name
  management {
    auto_upgrade = false
  }
}

resource "google_project_iam_audit_config" "exempt_user" {
  project = google_project.demo_proj.project_id
  service = "storage.googleapis.com"
  audit_log_config {
    log_type         = "DATA_READ"
    exempted_members = ["user:bob@example.com"]
  }
}

resource "google_kms_crypto_key" "slow_rotate" {
  name            = "slow-key"
  key_ring        = "ring1"
  rotation_period = "8640000s"
}

resource "google_kms_crypto_key" "good_rotate" {
  name            = "good-key"
  key_ring        = "ring1"
  rotation_period = "7776000s"
}
