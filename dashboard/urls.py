from django.urls import path
from . import views

urlpatterns = [
    path('', views.dashboard_home, name='dashboard'),
    path('graph-explorer/', views.graph_explorer, name='graph_explorer'),
    path('embeddings/', views.gnn_embeddings, name='gnn_embeddings'),
]