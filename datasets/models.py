from django.db import models
from django.conf import settings


class TrafficDataset(models.Model):
    DATASET_TYPES = (
        ('CTU-13', 'CTU-13'),
        ('CICIDS2017', 'CICIDS2017'),
        ('USTC-TFC', 'USTC-TFC'),
        ('CUSTOM', 'CUSTOM'),
    )
    STATUS_CHOICES = (
        ('READY', 'READY'),
        ('PROCESSING', 'PROCESSING'),
        ('ERROR', 'ERROR'),
    )

    name = models.CharField(max_length=120)
    dataset_type = models.CharField(max_length=20, choices=DATASET_TYPES, default='CUSTOM')
    file = models.FileField(upload_to='datasets/')
    records_count = models.IntegerField(default=0)
    features_count = models.IntegerField(default=0)
    file_size_kb = models.FloatField(default=0.0)
    k_neighbors = models.PositiveIntegerField(default=5)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='READY')
    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-uploaded_at']

    def __str__(self):
        return f"{self.name} ({self.dataset_type})"