from celery import Celery
from app.core.config import get_settings

celery = Celery("defisentinel", broker=get_settings().redis_url, backend=get_settings().redis_url,
                include=["app.workers.tasks"])
celery.conf.update(task_acks_late=True, worker_prefetch_multiplier=1,
                   task_time_limit=3600, task_soft_time_limit=3300)
