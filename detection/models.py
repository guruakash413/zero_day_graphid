from django.db import models
from django.conf import settings
from training.models import TrainingJob


class TrafficScan(models.Model):
    VERDICT_CHOICES = (
        ('MALICIOUS', 'MALICIOUS'),
        ('NORMAL', 'NORMAL'),
    )

    filename = models.CharField(max_length=255)
    file = models.FileField(upload_to='scans/')
    model_used = models.ForeignKey(TrainingJob, on_delete=models.SET_NULL, null=True, related_name='scans')
    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='traffic_scans')
    overall_verdict = models.CharField(max_length=20, choices=VERDICT_CHOICES, default='NORMAL')
    total_chunks = models.PositiveIntegerField(default=20)
    malicious_chunks = models.PositiveIntegerField(default=0)
    normal_chunks = models.PositiveIntegerField(default=20)
    avg_anomaly_score = models.FloatField(default=0.0)
    topology_data = models.JSONField(default=dict, blank=True)
    analyzed_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-analyzed_at']

    def __str__(self):
        return f"{self.filename} — {self.overall_verdict}"