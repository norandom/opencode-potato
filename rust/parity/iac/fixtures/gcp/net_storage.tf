resource "google_compute_firewall" "open_ssh" {
  name    = "open-ssh"
  network = "custom"
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_firewall" "open_all" {
  name          = "open-all"
  network       = "custom"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "all"
  }
}

resource "google_compute_firewall" "iap_safe" {
  name          = "iap-ssh"
  network       = "custom"
  source_ranges = ["35.235.240.0/20"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_firewall" "disabled_fw" {
  name          = "disabled-fw"
  network       = "custom"
  disabled      = true
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_network" "auto_net" {
  name = "auto-net"
}

resource "google_compute_network" "custom_safe" {
  name                    = "custom-safe"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "no_flow" {
  name          = "no-flow"
  ip_cidr_range = "10.2.0.0/16"
  region        = "us-central1"
  network       = google_compute_network.custom_safe.id
}

resource "google_storage_bucket" "bare_bucket" {
  name     = "demo-bare-gcs"
  location = "US"
}

resource "google_storage_bucket_iam_member" "public_bucket" {
  bucket = google_storage_bucket.bare_bucket.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

resource "google_cloud_run_v2_service" "public_run" {
  name     = "public-run"
  location = "us-central1"
}

resource "google_cloud_run_v2_service_iam_member" "public_run_invoker" {
  name     = google_cloud_run_v2_service.public_run.name
  location = "us-central1"
  role     = "roles/run.invoker"
  member   = "allUsers"
}

resource "google_cloudfunctions2_function" "no_public_invoker_fn" {
  name     = "internal-fn"
  location = "us-central1"
  service_config {
    ingress_settings = "ALLOW_ALL"
  }
}

resource "google_sql_database_instance" "open_sql" {
  name             = "open-sql"
  database_version = "POSTGRES_15"
  settings {
    tier = "db-f1-micro"
    ip_configuration {
      ipv4_enabled = true
      authorized_networks {
        value = "0.0.0.0/0"
      }
    }
  }
}

resource "google_redis_instance" "plain_redis" {
  name           = "plain-redis"
  memory_size_gb = 1
}
