from django.db import models
from django.conf import settings
from datasets.models import TrafficDataset


class TrainingJob(models.Model):
    STATUS_CHOICES = (
        ('PENDING', 'PENDING'),
        ('RUNNING', 'RUNNING'),
        ('COMPLETED', 'COMPLETED'),
        ('FAILED', 'FAILED'),
    )

    job_name = models.CharField(max_length=120)
    dataset = models.ForeignKey(TrafficDataset, on_delete=models.CASCADE, related_name='training_jobs')
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='PENDING')
    progress = models.PositiveIntegerField(default=0)
    epochs = models.PositiveIntegerField(default=60)
    accuracy = models.FloatField(default=0.0)
    f1_score = models.FloatField(default=0.0)
    precision_score = models.FloatField(default=0.0)
    recall_score = models.FloatField(default=0.0)
    anomaly_threshold = models.FloatField(default=0.0)
    model_path = models.CharField(max_length=255, blank=True)
    loss_history = models.JSONField(default=list, blank=True)
    graph_metrics = models.JSONField(default=dict, blank=True)
    embeddings_2d = models.JSONField(default=list, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.job_name} ({self.status})"