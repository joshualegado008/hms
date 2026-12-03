from rest_framework import viewsets
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.generics import RetrieveAPIView
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.views import TokenObtainPairView

from .audit import AuditMixin, log_action
from .models import AuditLog, Role, User
from .permissions import HasRole
from .serializers import (
    AuditLogSerializer,
    HMSTokenObtainPairSerializer,
    UserCreateSerializer,
    UserSerializer,
)


class LoginView(TokenObtainPairView):
    serializer_class = HMSTokenObtainPairSerializer
    permission_classes = [AllowAny]
    authentication_classes = []
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "login"  # rate limit set in settings (slows brute force)

    def post(self, request, *args, **kwargs):
        username = str(request.data.get("username", ""))[:150]
        try:
            response = super().post(request, *args, **kwargs)
        except AuthenticationFailed:
            log_action(request, AuditLog.Action.LOGIN_FAILED, username=username)
            raise
        user = User.objects.filter(username=username).first()
        log_action(request, AuditLog.Action.LOGIN, user=user, username=username)
        return response


class LogoutView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        try:
            RefreshToken(request.data["refresh"]).blacklist()
        except (KeyError, TokenError):
            return Response({"detail": "Invalid refresh token."}, status=400)
        log_action(request, AuditLog.Action.LOGOUT)
        return Response(status=204)


class MeView(RetrieveAPIView):
    serializer_class = UserSerializer
    permission_classes = [IsAuthenticated]

    def get_object(self):
        return self.request.user


class UserViewSet(AuditMixin, viewsets.ModelViewSet):
    """Admin-only user management. Users are deactivated, never hard-deleted."""

    queryset = User.objects.all().order_by("username")
    permission_classes = [HasRole]
    allowed_roles = [Role.ADMIN]
    audit_model_name = "User"

    def get_serializer_class(self):
        return UserCreateSerializer if self.action == "create" else UserSerializer

    def perform_destroy(self, instance):
        instance.is_active = False
        instance.save(update_fields=["is_active"])
        self._audit(AuditLog.Action.DELETE, instance.pk, {"soft_delete": True})


class AuditLogViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = AuditLog.objects.all()
    serializer_class = AuditLogSerializer
    permission_classes = [HasRole]
    allowed_roles = [Role.ADMIN]

    def get_queryset(self):
        qs = super().get_queryset()
        for param in ("user", "action", "model_name", "object_id"):
            value = self.request.query_params.get(param)
            if value:
                qs = qs.filter(**{param: value})
        return qs
