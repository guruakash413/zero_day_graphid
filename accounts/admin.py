from django.contrib import admin

# Register your models here.
from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from .models import CustomUser

@admin.register(CustomUser)
class CustomUserAdmin(UserAdmin):
    model = CustomUser
    list_display = ('username', 'email', 'role', 'organization', 'security_id', 'is_staff')
    fieldsets = UserAdmin.fieldsets + (
        ('SOC Operator Details', {'fields': ('role', 'organization', 'security_id')}),
    )
    add_fieldsets = UserAdmin.add_fieldsets + (
        ('SOC Operator Details', {'fields': ('role', 'organization', 'security_id')}),
    )