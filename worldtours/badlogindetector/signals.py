from django.db.models.signals import post_save, pre_delete, pre_save
from django.dispatch import receiver

from .models import Alert, HostEvent, LoginAttempt, NetworkFlow, SecurityActivity


def _record_activity(activity_type, summary, object_id=''):
    SecurityActivity.objects.create(
        activity_type=activity_type,
        summary=summary,
        object_id=str(object_id),
    )


@receiver(pre_save, sender=Alert, dispatch_uid='security_activity_alert_pre_save')
def remember_alert_state(sender, instance, raw=False, **_kwargs):
    del sender, _kwargs
    if raw or not instance.pk:
        instance._security_activity_previous = None
        return
    instance._security_activity_previous = (
        Alert.objects.filter(pk=instance.pk)
        .values('machine', 'threat_description', 'source', 'deleted_at')
        .first()
    )


@receiver(post_save, sender=Alert, dispatch_uid='security_activity_alert_post_save')
def record_alert_activity(sender, instance, created, raw=False, **_kwargs):
    del sender, _kwargs
    if raw:
        return
    previous = getattr(instance, '_security_activity_previous', None)
    if created:
        _record_activity(
            'alert_created',
            f"New alert: {instance.threat_description} on {instance.machine} "
            f"(source: {instance.source or 'unknown'}).",
            instance.pk,
        )
    elif previous:
        if previous['deleted_at'] != instance.deleted_at:
            action = 'cleared' if instance.deleted_at else 'restored'
            _record_activity(
                f'alert_{action}',
                f"Alert {action}: {instance.threat_description} on {instance.machine}.",
                instance.pk,
            )
        else:
            changed_fields = [
                field
                for field in ('machine', 'threat_description', 'source')
                if previous[field] != getattr(instance, field)
            ]
            if changed_fields:
                _record_activity(
                    'alert_updated',
                    f"Alert updated ({', '.join(changed_fields)}): "
                    f"{instance.threat_description} on {instance.machine}.",
                    instance.pk,
                )


@receiver(pre_delete, sender=Alert, dispatch_uid='security_activity_alert_pre_delete')
def record_alert_deletion(sender, instance, **_kwargs):
    del sender, _kwargs
    _record_activity(
        'alert_deleted',
        f"Alert deleted: {instance.threat_description} on {instance.machine}.",
        instance.pk,
    )


@receiver(post_save, sender=HostEvent, dispatch_uid='security_activity_host_event')
def record_host_event_activity(sender, instance, created, raw=False, **_kwargs):
    del sender, _kwargs
    if not created or raw:
        return
    account = f", account {instance.account}" if instance.account else ''
    source_ip = f", source IP {instance.source_ip}" if instance.source_ip else ''
    _record_activity(
        'host_event',
        f"Host event {instance.event_code} ({instance.outcome}) on {instance.host}"
        f"{account}{source_ip}.",
        instance.pk,
    )


@receiver(post_save, sender=NetworkFlow, dispatch_uid='security_activity_network_flow')
def record_network_flow_activity(sender, instance, created, raw=False, **_kwargs):
    del sender, _kwargs
    if not created or raw:
        return
    description = (
        f"Network flow on {instance.host}: {instance.bytes_transferred} bytes "
        f"to {instance.destination_ip} ({instance.direction}, {instance.action})"
    )
    if instance.is_anomalous:
        description += '; flagged as anomalous egress'
    _record_activity('network_flow', description + '.', instance.pk)


@receiver(post_save, sender=LoginAttempt, dispatch_uid='security_activity_login_attempt')
def record_login_activity(sender, instance, created, raw=False, **_kwargs):
    del sender, _kwargs
    if not created or raw:
        return
    outcome = 'successful' if instance.successful else 'failed'
    _record_activity(
        'login_attempt',
        f"Application login {outcome} from {instance.source_ip}.",
        instance.pk,
    )
