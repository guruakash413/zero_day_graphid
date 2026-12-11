from django.db import models
from django.conf import settings


class IntelReport(models.Model):
    REPORT_TYPES = (
        ('DETECTION SUMMARY', 'DETECTION SUMMARY'),
        ('MODEL TRAINING', 'MODEL TRAINING'),
    )

    title = models.CharField(max_length=255)
    report_type = models.CharField(max_length=30, choices=REPORT_TYPES)
    generated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    file = models.FileField(upload_to='reports/')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.title} ({self.report_type})"