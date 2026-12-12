resource "kubernetes_deployment_v1" "tf_app" {
  metadata {
    name      = "tf-app"
    namespace = "prod"
  }
  spec {
    template {
      spec {
        container {
          name  = "api"
          image = "myapp:latest"
          security_context {
            privileged = true
          }
        }
      }
    }
  }
}

resource "kubernetes_service_v1" "tf_nodeport" {
  metadata {
    name      = "tf-svc"
    namespace = "prod"
  }
  spec {
    type = "NodePort"
  }
}
