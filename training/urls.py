from django.urls import path
from . import views

urlpatterns = [
    path('', views.training_list, name='training_list'),
    path('new/', views.start_training, name='start_training'),
    path('<int:pk>/metrics/', views.training_metrics, name='training_metrics'),
]