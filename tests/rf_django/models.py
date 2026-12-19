"""
A copy of resources as the corpus describes it (docs and folders), in each
shape ``to_django`` reads: ancestors in a ``JSONField`` (Postgres jsonb,
MySQL json, SQLite text) or a Postgres ``ArrayField``, and an organization
reached through a relation. Their tables are created by the tests, per
database.
"""

from __future__ import annotations

from django.contrib.postgres.fields import ArrayField
from django.db import models


class Doc(models.Model):
    id = models.CharField(max_length=64, primary_key=True)
    org_id = models.CharField(max_length=64, null=True)
    ancestor_ids = models.JSONField(null=True)
    parent_id = models.CharField(max_length=64, null=True)
    title = models.CharField(max_length=64, null=True)

    class Meta:
        app_label = "rf_django"
        db_table = "dj_docs"


class ArrayDoc(models.Model):
    """Postgres only: ancestors as ``text[]``."""

    id = models.CharField(max_length=64, primary_key=True)
    org_id = models.CharField(max_length=64, null=True)
    ancestor_ids = ArrayField(models.TextField(), null=True)
    parent_id = models.CharField(max_length=64, null=True)

    class Meta:
        app_label = "rf_django"
        db_table = "dj_array_docs"


class Folder(models.Model):
    id = models.CharField(max_length=64, primary_key=True)
    # Field "parent", column "parent_id": the adapter maps the hierarchy through _meta.
    parent = models.ForeignKey(
        "self", null=True, db_column="parent_id", db_constraint=False, on_delete=models.DO_NOTHING
    )

    class Meta:
        app_label = "rf_django"
        db_table = "dj_folders"


class Account(models.Model):
    id = models.CharField(max_length=64, primary_key=True)
    org = models.CharField(max_length=64, null=True, db_column="org_external_id")
    ancestors = models.JSONField(null=True)

    class Meta:
        app_label = "rf_django"
        db_table = "dj_accounts"


class Note(models.Model):
    """A row whose organization and ancestors are its account's: columns as relation paths."""

    id = models.CharField(max_length=64, primary_key=True)
    account = models.ForeignKey(Account, null=True, db_constraint=False, on_delete=models.DO_NOTHING)
    tags = models.ManyToManyField(Account, related_name="tagged_notes")

    class Meta:
        app_label = "rf_django"
        db_table = "dj_notes"
