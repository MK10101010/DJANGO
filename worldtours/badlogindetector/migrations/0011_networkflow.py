from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('asiatoursagency', '0010_hostevent'),
    ]

    operations = [
        migrations.CreateModel(
            name='NetworkFlow',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('host', models.CharField(db_index=True, max_length=255)),
                ('flow_id', models.CharField(max_length=128)),
                ('source_ip', models.GenericIPAddressField()),
                ('destination_ip', models.GenericIPAddressField(db_index=True)),
                ('bytes_transferred', models.PositiveBigIntegerField()),
                ('event_time', models.DateTimeField(db_index=True)),
                ('direction', models.CharField(max_length=16)),
                ('action', models.CharField(max_length=16)),
                ('is_egress', models.BooleanField(db_index=True)),
                ('is_public_destination', models.BooleanField()),
                ('is_anomalous', models.BooleanField(db_index=True, default=False)),
                ('received_at', models.DateTimeField(auto_now_add=True)),
            ],
            options={
                'indexes': [
                    models.Index(fields=['host', 'event_time'], name='netflow_host_time_idx'),
                    models.Index(fields=['is_anomalous', 'event_time'], name='netflow_anomaly_time_idx'),
                ],
                'constraints': [
                    models.UniqueConstraint(fields=('host', 'flow_id'), name='unique_network_flow_host_id'),
                ],
            },
        ),
    ]
