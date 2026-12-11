from django.db import models

# Create your models here.
from django.contrib.auth.models import AbstractUser
from django.db import models

class CustomUser(AbstractUser):
    ROLE_CHOICES = (
        ('admin', 'Admin'),
        ('user', 'User'),
    )
    role = models.CharField(max_length=10, choices=ROLE_CHOICES, default='user')
    organization = models.CharField(max_length=100, blank=True, default='GLOBAL_SOC')
    security_id = models.CharField(max_length=20, blank=True, default='SEC-OP-001')

    def __str__(self):
        return f"{self.username} ({self.role})"