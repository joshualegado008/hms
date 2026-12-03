from rest_framework.permissions import BasePermission

from .models import Role


class HasRole(BasePermission):
    """Allow access only to roles listed in `allowed_roles` on the view.

    Deny by default: a view that forgets to set allowed_roles is closed.

        class PatientViewSet(ModelViewSet):
            permission_classes = [HasRole]
            allowed_roles = [Role.RECEPTIONIST, Role.DOCTOR, Role.NURSE]
    """

    def has_permission(self, request, view):
        user = request.user
        if not (user and user.is_authenticated and user.is_active):
            return False
        allowed = getattr(view, "allowed_roles", None)
        if not allowed:
            return False
        return user.role in allowed


class IsAdminRole(BasePermission):
    def has_permission(self, request, view):
        user = request.user
        return bool(user and user.is_authenticated and user.role == Role.ADMIN)
