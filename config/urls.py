from django.urls import path
from django.views.generic import RedirectView
from panel import views
urlpatterns = [
    path("", views.index), 
    path("stats/", views.stats), 
    path("collector/", views.index, {"page": "collector"}), 
    path("aras/<str:name>", views.aras_file), 
    path("ip/", views.ip), 
    path("servers/", views.index, {"page": "servers"}), 
    path("links/", views.link_api), 
    path("downloads/", views.download_page), 
    path("downloads/api/", views.download_api), 
    path("share/", views.index, {"page": "share"}), 
    path("settings/", views.index, {"page": "settings"}), 
    path("phone/", RedirectView.as_view(url="/share/")), 
    path("network/", RedirectView.as_view(url="/share/")), 
    path("extensions/", RedirectView.as_view(url="/settings/"))
    ]
