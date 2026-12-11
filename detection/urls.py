from django.urls import path
from . import views

urlpatterns = [
    path('upload/', views.upload_traffic, name='detection_upload'),
    path('history/', views.detection_history, name='detection_history'),
    path('result/<int:pk>/', views.detection_result, name='detection_result'),
]