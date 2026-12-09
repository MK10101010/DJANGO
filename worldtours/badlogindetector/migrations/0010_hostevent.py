from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('asiatoursagency', '0009_loginattempt'),
    ]

    operations = [
        migrations.AlterField(
            model_name='alert',
            name='machine',
            field=models.CharField(max_length=255),
        ),
        migrations.CreateModel(
            name='HostEvent',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('host', models.CharField(db_index=True, max_length=255)),
                ('source', models.CharField(max_length=32)),
                ('source_event_id', models.CharField(max_length=128)),
                ('event_code', models.CharField(db_index=True, max_length=32)),
                ('event_time', models.DateTimeField(db_index=True)),
                ('account', models.CharField(blank=True, max_length=255)),
                ('source_ip', models.GenericIPAddressField(blank=True, db_index=True, null=True)),
                ('logon_type', models.PositiveSmallIntegerField(blank=True, null=True)),
                ('outcome', models.CharField(choices=[('success', 'Success'), ('failure', 'Failure'), ('privilege', 'Privilege-related'), ('other', 'Other')], db_index=True, max_length=16)),
                ('received_at', models.DateTimeField(auto_now_add=True)),
            ],
            options={
                'indexes': [
                    models.Index(fields=['host', 'source_ip', 'event_time'], name='hostevent_ip_time_idx'),
                    models.Index(fields=['outcome', 'event_time'], name='hostevent_outcome_time_idx'),
                ],
                'constraints': [
                    models.UniqueConstraint(fields=('host', 'source', 'source_event_id'), name='unique_host_event_source_id'),
                ],
            },
        ),
    ]