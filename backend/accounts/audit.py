from .models import AuditLog


def get_client_ip(request):
    # Only trust X-Forwarded-For when the app runs behind your own reverse proxy (Nginx).
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR")


def log_action(request, action, *, user=None, username="", model_name="",
               object_id="", details=None):
    """Write one audit entry. Call this from views for anything worth tracking."""
    if user is None:
        candidate = getattr(request, "user", None)
        if candidate is not None and candidate.is_authenticated:
            user = candidate
    AuditLog.objects.create(
        user=user,
        username=(user.username if user else username)[:150],
        action=action,
        model_name=model_name,
        object_id=str(object_id)[:64],
        ip_address=get_client_ip(request),
        user_agent=request.META.get("HTTP_USER_AGENT", "")[:300],
        method=request.method,
        path=request.path[:300],
        details=details or {},
    )


class AuditMixin:
    """Add to any DRF ModelViewSet to log view/create/update/delete automatically.

    Set `audit_model_name` on the viewset, e.g. audit_model_name = "Patient".
    """

    audit_model_name = ""

    def _audit(self, action, object_id="", details=None):
        log_action(
            self.request,
            action,
            model_name=self.audit_model_name or self.queryset.model.__name__,
            object_id=object_id,
            details=details,
        )

    def retrieve(self, request, *args, **kwargs):
        response = super().retrieve(request, *args, **kwargs)
        self._audit(AuditLog.Action.VIEW, kwargs.get(self.lookup_field or "pk", ""))
        return response

    def perform_create(self, serializer):
        instance = serializer.save()
        self._audit(AuditLog.Action.CREATE, instance.pk)

    def perform_update(self, serializer):
        instance = serializer.save()
        self._audit(
            AuditLog.Action.UPDATE,
            instance.pk,
            {"fields": sorted(serializer.validated_data.keys())},
        )

    def perform_destroy(self, instance):
        pk = instance.pk
        super().perform_destroy(instance)
        self._audit(AuditLog.Action.DELETE, pk)
