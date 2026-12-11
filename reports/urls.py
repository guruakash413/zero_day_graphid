from django.urls import path
from . import views

urlpatterns = [
    path('', views.report_list, name='report_list'),
    path('generate/detection/<int:scan_id>/', views.generate_detection_report, name='generate_detection_report'),
    path('generate/training/<int:job_id>/', views.generate_training_report, name='generate_training_report'),
    path('download/<int:pk>/', views.download_report, name='download_report'),
]