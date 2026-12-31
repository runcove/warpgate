<script lang="ts">
    import {
        Alert,
        Button,
        Form,
        FormGroup,
        Input,
        Modal,
        ModalBody,
        ModalFooter,
    } from '@sveltestrap/sveltestrap'
    import { stringifyError } from 'common/errors'
    import Loadable from 'common/Loadable.svelte'
    import { api } from 'gateway/lib/api'
    import type { ExistingSsoCredential } from './lib/api'

    interface Props {
        isOpen: boolean
        instance: ExistingSsoCredential | null
        save: (
            provider: string | null,
            email: string | null,
            subject: string | null,
        ) => Promise<void>
    }

    let { isOpen = $bindable(true), instance, save }: Props = $props()

    let provider: string | null = $state(null)
    let email: string = $state('')
    let subject: string = $state('')
    let validated = $state(false)
    let saving = $state(false)
    let error: string | null = $state(null)

    // Closes only once saved: a refusal says what to change
    async function _save() {
        if (saving) {
            return
        }
        saving = true
        error = null
        try {
            await save(provider, email.trim() || null, subject.trim() || null)
            isOpen = false
        } catch (err) {
            error = await stringifyError(err)
        } finally {
            saving = false
        }
    }

    function _cancel() {
        isOpen = false
    }
</script>

<Modal
    toggle={_cancel}
    {isOpen}
    on:open={() => {
        if (instance) {
            provider = instance.provider ?? null
            email = instance.email ?? ''
            subject = instance.subject ?? ''
        }
    }}
>
    <Form
        {validated}
        on:submit={e => {
            _save()
            e.preventDefault()
        }}
    >
        <ModalBody>
            <Loadable promise={api.getSsoProviders()}>
                {#snippet children(providers)}
                    {@const matchesBySubject = providers.find(
                        p => p.name === provider,
                    )?.supportsSubjectMatching}
                    {#if !providers.length}
                        <Alert color="warning">
                            You don't have any SSO providers configured. Add
                            them to your config file first.
                        </Alert>
                    {/if}
                    <FormGroup floating label="SSO provider">
                        <Input bind:value={provider} type="select">
                            <option value={null} selected>Any</option>
                            {#each providers as provider (provider.name)}
                                <option value={provider.name}>
                                    {provider.label ?? provider.name}
                                </option>
                            {/each}
                        </Input>
                    </FormGroup>

                    <FormGroup floating label="E-mail">
                        <Input
                            type="email"
                            required={!matchesBySubject}
                            bind:value={email}
                        />
                    </FormGroup>

                    {#if matchesBySubject}
                        <FormGroup floating label="Subject (sub)" spacing="0">
                            <Input
                                type="text"
                                required
                                maxlength={255}
                                bind:value={subject}
                            />
                        </FormGroup>
                    {/if}
                {/snippet}
            </Loadable>
            {#if error}
                <Alert color="danger" class="mt-3 mb-0">{error}</Alert>
            {/if}
        </ModalBody>
        <ModalFooter>
            <Button
                type="submit"
                color="primary"
                class="modal-button"
                disabled={saving}
                on:click={() => (validated = true)}
            >
                Save
            </Button>

            <Button
                type="button"
                class="modal-button"
                color="secondary"
                on:click={_cancel}
            >
                Cancel
            </Button>
        </ModalFooter>
    </Form>
</Modal>
